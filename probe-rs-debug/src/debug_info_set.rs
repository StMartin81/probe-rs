use std::{
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

use object::{Object, ObjectSection};

use crate::{
    CallerFrameInfo, DebugError, DebugInfo, StackFrame, StackFrameInfo, TypedPath,
    VerifiedBreakpoint,
};

/// Debug information for independently linked images on a single core.
pub struct DebugInfoSet {
    images: Vec<Arc<Image>>,
    has_primary: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures() -> [PathBuf; 2] {
        ["nRF52833_xxAA_full_unwind.elf", "RP2040_full_unwind.elf"].map(|file| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/debug-unwind-tests")
                .join(file)
        })
    }

    #[test]
    fn symbol_files_route_by_linked_vma_and_fan_out_shared_source() {
        let set = DebugInfoSet::from_files(None, &fixtures()).unwrap();
        let first = set.at_address(0x25c).unwrap();
        let second = set.at_address(0x10000388).unwrap();
        assert!(!std::ptr::eq(first, second));
        assert!(set.at_address(0x20000000).is_none());
        let location = first.get_source_location(0x25c).unwrap();
        assert_eq!(location.line, Some(47));
        let matches = [49, 39, 59, 62, 64, 68, 69, 73]
            .into_iter()
            .find_map(|line| {
                let matches = set.breakpoints(location.path.to_path(), line, None).ok()?;
                (matches.len() == 2).then_some(matches)
            })
            .expect("both fixture images contain stoppable statements in interrupt.rs");
        assert_eq!(matches.len(), 2);
        assert!(std::ptr::eq(
            set.at_address(matches[0].address).unwrap(),
            first
        ));
        assert!(std::ptr::eq(
            set.at_address(matches[1].address).unwrap(),
            second
        ));
    }

    #[test]
    fn symbol_files_reject_overlapping_images() {
        let [first, _] = fixtures();
        let error = DebugInfoSet::from_files(Some(&first), std::slice::from_ref(&first))
            .err()
            .unwrap();
        assert!(error.to_string().contains("overlaps"));
    }
}

struct Image {
    info: DebugInfo,
    path: PathBuf,
    // None preserves the address lookup behavior of the legacy single-file API.
    ranges: Option<Vec<Range<u64>>>,
}

impl Image {
    fn contains(&self, address: u64) -> bool {
        self.ranges
            .as_ref()
            .is_none_or(|ranges| ranges.iter().any(|range| range.contains(&address)))
    }

    fn from_file(path: &Path) -> Result<Self, DebugError> {
        let error = |message: &str| DebugError::Other(format!("{}: {message}", path.display()));
        let bytes = std::fs::read(path).map_err(|e| error(&e.to_string()))?;
        let elf = object::File::parse(bytes.as_slice()).map_err(|e| error(&e.to_string()))?;
        if elf.format() != object::BinaryFormat::Elf
            || !matches!(
                elf.kind(),
                object::ObjectKind::Executable | object::ObjectKind::Dynamic
            )
        {
            return Err(error("expected a linked ELF image"));
        }
        let mut ranges = Vec::new();
        for section in elf.sections() {
            let executable = object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR;
            if section.size() == 0
                || !matches!(section.flags(), object::SectionFlags::Elf { sh_flags, .. } if sh_flags & executable == executable)
            {
                continue;
            }
            let start = section.address();
            let end = start
                .checked_add(section.size())
                .ok_or_else(|| error("executable section address overflows"))?;
            ranges.push(start..end);
        }
        if ranges.is_empty() {
            return Err(error("ELF has no allocated executable sections"));
        }
        Ok(Self {
            info: DebugInfo::from_file_data(path, &bytes).map_err(|e| error(&e.to_string()))?,
            path: path.to_path_buf(),
            ranges: Some(ranges),
        })
    }

    fn check_overlap(&self, images: &[Arc<Image>]) -> Result<(), DebugError> {
        for range in self.ranges.iter().flatten() {
            for other in images {
                if let Some(overlap) = other
                    .ranges
                    .iter()
                    .flatten()
                    .find(|r| range.start < r.end && r.start < range.end)
                {
                    return Err(DebugError::Other(format!(
                        "{}: executable VMA {:#x}..{:#x} overlaps {} ({:#x}..{:#x})",
                        self.path.display(),
                        range.start,
                        range.end,
                        other.path.display(),
                        overlap.start,
                        overlap.end
                    )));
                }
            }
        }
        Ok(())
    }
}

impl DebugInfoSet {
    /// Wrap legacy single-file debug information without restricting address lookup.
    pub fn single(info: DebugInfo) -> Self {
        Self {
            images: vec![Arc::new(Image {
                info,
                path: PathBuf::new(),
                ranges: None,
            })],
            has_primary: true,
        }
    }

    /// Load linked ELFs at their executable section VMAs, without relocation.
    /// Different images may not claim any of the same executable addresses.
    pub fn from_files(primary: Option<&Path>, supplements: &[PathBuf]) -> Result<Self, DebugError> {
        if primary.is_none() && supplements.is_empty() {
            return Err(DebugError::Other("No symbol files specified".into()));
        }
        let mut images = Vec::new();
        for path in primary
            .into_iter()
            .chain(supplements.iter().map(PathBuf::as_path))
        {
            let image = Image::from_file(path)?;
            image.check_overlap(&images)?;
            images.push(Arc::new(image));
        }
        Ok(Self {
            images,
            has_primary: primary.is_some(),
        })
    }

    /// Validate and replace the primary image, retaining the already loaded supplemental images.
    pub fn with_primary(&self, path: &Path) -> Result<Self, DebugError> {
        let primary = Image::from_file(path)?;
        let supplements = &self.images[usize::from(self.has_primary)..];
        primary.check_overlap(supplements)?;
        let mut images = vec![Arc::new(primary)];
        images.extend_from_slice(supplements);
        Ok(Self {
            images,
            has_primary: true,
        })
    }

    /// The image owning this instruction address, if any.
    pub fn at_address(&self, address: u64) -> Option<&DebugInfo> {
        self.images
            .iter()
            .find(|image| image.contains(address))
            .map(|image| &image.info)
    }

    /// Select using the physical PC, not an inline frame's displayed call site.
    pub fn for_frame(&self, frame: &StackFrame) -> Option<&DebugInfo> {
        let pc = frame
            .registers
            .get_program_counter()
            .and_then(|r| r.value)
            .unwrap_or(frame.pc);
        self.at_address(pc.try_into().ok()?)
    }

    /// Get the physical caller's state from the next frame in unwind order.
    /// An inline callee shares its registers with its enclosing frame, so its entry state is unknown.
    pub fn caller_for_frame<'a>(
        &'a self,
        frame: &StackFrame,
        next_frame: Option<&'a StackFrame>,
    ) -> Option<CallerFrameInfo<'a>> {
        if frame.is_inlined {
            return None;
        }
        // The next frame may display an inline function, but has the physical caller's registers.
        let caller = next_frame?;
        Some(CallerFrameInfo {
            debug_info: self.for_frame(caller)?,
            frame: StackFrameInfo {
                registers: &caller.registers,
                frame_base: caller.frame_base,
                canonical_frame_address: caller.canonical_frame_address,
                caller: None,
            },
        })
    }

    /// Resolve at most one location per image, in configured order.
    pub fn breakpoints(
        &self,
        path: TypedPath<'_>,
        line: u64,
        column: Option<u64>,
    ) -> Result<Vec<VerifiedBreakpoint>, DebugError> {
        let mut locations = Vec::new();
        let mut error = None;
        for image in &self.images {
            match image.info.get_breakpoint_location(path, line, column) {
                Ok(bp) if image.contains(bp.address) => locations.push(bp),
                Ok(_) => {}
                Err(e) => error = Some(e),
            }
        }
        if locations.is_empty() {
            Err(error.unwrap_or_else(|| {
                DebugError::Other("No executable breakpoint location in the symbol files".into())
            }))
        } else {
            Ok(locations)
        }
    }
}
