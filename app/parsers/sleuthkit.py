import subprocess
from pathlib import Path
from typing import Optional, List, Literal
from pydantic import BaseModel, Field

# ============================================================================
# SCHEMAS
# ============================================================================

class ImageMetadata(BaseModel):
    """EWF image metadata extracted from ewfinfo"""
    image_path: str
    image_type: str = Field(description="E.g., EnCase 5, EnCase 6, FTK Imager")
    media_type: str = Field(default="", description="E.g., fixed, removable, optical")
    is_physical: bool = Field(default=False, description="'yes' or 'no' flag from ewfinfo converted to boolean")
    
    # Hash values embedded in metadata
    md5: Optional[str] = None
    sha1: Optional[str] = None
    
    # Administrative data
    acquisition_date: Optional[str] = None
    case_number: Optional[str] = None
    evidence_number: Optional[str] = None
    examiner_name: Optional[str] = None
    notes: Optional[str] = None
    
    # Geometry and Size metrics
    sector_count: Optional[int] = None
    bytes_per_sector: Optional[int] = None
    media_size_bytes: Optional[int] = Field(None, description="Total size in bytes calculated or parsed")


class ImageVerificationResult(BaseModel):
    """Result of image verification from ewfverify"""
    image_path: str
    status: Literal["success", "failed", "error"] = Field(
        description="'success' if hashes match, 'failed' on mismatch, 'error' on tool crash/missing files"
    )
    hash_valid: bool = Field(description="True if calculated hash matches stored metadata hash")
    calculated_md5: Optional[str] = Field(None, description="The MD5 hash computed by ewfverify")
    stored_md5: Optional[str] = Field(None, description="The expected MD5 hash stored inside the EWF file")
    message: str = Field(description="Raw terminal output summary or custom error text")
    metadata: Optional[ImageMetadata] = None


class MountResult(BaseModel):
    """Result of mounting operation"""
    status: Literal["success", "error"]
    mount_point: str
    message: str


class SectorInfo(BaseModel):
    """Sector information from img_stat"""
    sector_size: int
    total_sectors: Optional[int] = None
    message: str


class PartitionEntry(BaseModel):
    """Partition table entry"""
    address: str
    length: str
    description: str
    flags: str


class PartitionTable(BaseModel):
    """Partition table info"""
    status: Literal["success", "error"]
    partitions: List[PartitionEntry]
    message: str


class FilesystemStats(BaseModel):
    """Filesystem metadata"""
    filesystem_type: str
    block_size: Optional[int] = None
    total_inodes: Optional[int] = None
    cluster_size: Optional[int] = None
    mft_location: Optional[str] = None
    message: str


class FileEntry(BaseModel):
    """File system entry"""
    name: str
    inode: str
    allocated: bool
    size: Optional[int] = None
    mac_times: Optional[dict[str, str]] = None


class InodeStats(BaseModel):
    """Inode metadata"""
    inode: str
    size: Optional[int] = None
    allocated: bool
    mac_times: dict[str, str]  # {modified, accessed, changed, birth}
    blocks: Optional[List[str]] = None
    message: str


class BodyfileEntry(BaseModel):
    """Bodyfile format entry for timeline generation"""
    md5: str
    name: str
    inode: str
    mode: str
    uid: str
    gid: str
    size: str
    atime: str
    mtime: str
    ctime: str
    crtime: str


class TimelineResult(BaseModel):
    """Generated timeline result"""
    status: Literal["success", "error"]
    total_entries: int
    output_file: str
    message: str


class CarveResult(BaseModel):
    """File carving result"""
    status: Literal["success", "error"]
    recovered_count: int
    output_directory: str
    message: str


class HashManifest(BaseModel):
    """Hash manifest for files"""
    status: Literal["success", "error"]
    file_count: int
    output_file: str
    message: str


# ============================================================================
# SLEUTHKIT IMAGE ANALYZER
# ============================================================================

class SleuthKitAnalyzer:
    """Comprehensive SleuthKit analyzer for forensic image processing"""
    
    def __init__(self, image_path: str, mount_root: str = "/mnt"):
        self.image_path = Path(image_path)
        self.mount_root = Path(mount_root)
        self.ewf_mount = self.mount_root / "ewf"
        self.fs_mount = self.mount_root / "fs"
    
    # ========================================================================
    # 1-2. VERIFY IMAGE
    # ========================================================================
    
    async def extract_metadata(self) -> ImageMetadata:
        """Extract metadata from EWF image using ewfinfo"""
        try:
            result = subprocess.run(
                ["ewfinfo", str(self.image_path)],
                capture_output=True,
                text=True,
                timeout=60,
                check=True
            )
            metadata = self._parse_ewfinfo(result.stdout)
            metadata.image_path = str(self.image_path)
            return metadata
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"ewfinfo failed: {e.stderr}")
    
    async def verify_image(self) -> ImageVerificationResult:
        """Verify image hash integrity using ewfverify"""
        try:
            metadata = await self.extract_metadata()
            
            result = subprocess.run(
                ["ewfverify", str(self.image_path)],
                capture_output=True,
                text=True,
                timeout=3600
            )
            
            hash_valid = result.returncode == 0
            verification = self.parse_ewfverify_output(result.stdout, metadata)
            verification.status = "success" if hash_valid else "failed"
            
            return verification
        
        except subprocess.TimeoutExpired:
            return ImageVerificationResult(
                status="error",
                image_path=str(self.image_path),
                hash_valid=False,
                calculated_md5=None,
                stored_md5=None,
                message="Verification timeout"
            )
        except Exception as e:
            return ImageVerificationResult(
                status="error",
                image_path=str(self.image_path),
                hash_valid=False,
                calculated_md5=None,
                stored_md5=None,
                message=str(e)
            )
    
    # ========================================================================
    # 3-4. MOUNT/UNMOUNT EWF IMAGE
    # ========================================================================
    
    async def mount_ewf(self) -> MountResult:
        """Mount E01/EWF image as raw device"""
        try:
            self.ewf_mount.mkdir(parents=True, exist_ok=True)
            
            result = subprocess.run(
                ["sudo", "ewfmount", str(self.image_path), str(self.ewf_mount)],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode != 0:
                return MountResult(
                    status="error",
                    mount_point=str(self.ewf_mount),
                    message=f"ewfmount failed: {result.stderr}"
                )
            
            return MountResult(
                status="success",
                mount_point=str(self.ewf_mount),
                message=f"EWF mounted at {self.ewf_mount}"
            )
        except Exception as e:
            return MountResult(status="error", mount_point=str(self.ewf_mount), message=str(e))
    
    async def unmount_ewf(self) -> MountResult:
        """Unmount EWF image"""
        try:
            result = subprocess.run(
                ["sudo", "umount", str(self.ewf_mount)],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode != 0:
                return MountResult(status="error", mount_point=str(self.ewf_mount), message=result.stderr)
            
            return MountResult(
                status="success",
                mount_point=str(self.ewf_mount),
                message="EWF unmounted"
            )
        except Exception as e:
            return MountResult(status="error", mount_point=str(self.ewf_mount), message=str(e))
    
    # ========================================================================
    # 5. GET SECTOR SIZE
    # ========================================================================
    
    async def get_sector_size(self) -> SectorInfo:
        """Get sector size from image using img_stat"""
        try:
            ewf_device = self.ewf_mount / "ewf1"
            
            result = subprocess.run(
                ["img_stat", str(ewf_device)],
                capture_output=True,
                text=True,
                timeout=30,
                check=True
            )
            
            sector_size = 512  # Default
            for line in result.stdout.split("\n"):
                if "Sector Size" in line:
                    try:
                        sector_size = int(line.split(":")[-1].strip())
                    except ValueError:
                        pass
            
            return SectorInfo(sector_size=sector_size, message="OK")
        except Exception as e:
            return SectorInfo(sector_size=512, message=str(e))
    
    # ========================================================================
    # 6. LIST PARTITIONS
    # ========================================================================
    
    async def list_partitions(self) -> PartitionTable:
        """List partition table using mmls"""
        try:
            ewf_device = self.ewf_mount / "ewf1"
            
            result = subprocess.run(
                ["mmls", str(ewf_device)],
                capture_output=True,
                text=True,
                timeout=30,
                check=True
            )
            
            partitions: List[PartitionEntry] = []
            for line in result.stdout.split("\n"):
                line = line.strip()
                if not line or line.startswith("Sector"):
                    continue
                
                parts = line.split()
                if len(parts) >= 4:
                    partitions.append(PartitionEntry(
                        address=parts[0],
                        length=parts[1],
                        description=" ".join(parts[3:]),
                        flags=parts[2] if len(parts) > 2 else ""
                    ))
            
            return PartitionTable(status="success", partitions=partitions, message="OK")
        except Exception as e:
            return PartitionTable(status="error", partitions=[], message=str(e))
    
    # ========================================================================
    # 7-8. MOUNT/UNMOUNT FILESYSTEM
    # ========================================================================
    
    async def mount_filesystem(self, partition: str) -> MountResult:
        """Mount filesystem partition (read-only)"""
        try:
            self.fs_mount.mkdir(parents=True, exist_ok=True)
            
            result = subprocess.run(
                ["sudo", "mount", "-o", "ro", partition, str(self.fs_mount)],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode != 0:
                return MountResult(status="error", mount_point=str(self.fs_mount), message=result.stderr)
            
            return MountResult(status="success", mount_point=str(self.fs_mount), message="Filesystem mounted")
        except Exception as e:
            return MountResult(status="error", mount_point=str(self.fs_mount), message=str(e))
    
    async def unmount_filesystem(self) -> MountResult:
        """Unmount filesystem"""
        try:
            result = subprocess.run(
                ["sudo", "umount", str(self.fs_mount)],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode != 0:
                return MountResult(status="error", mount_point=str(self.fs_mount), message=result.stderr)
            
            return MountResult(status="success", mount_point=str(self.fs_mount), message="Filesystem unmounted")
        except Exception as e:
            return MountResult(status="error", mount_point=str(self.fs_mount), message=str(e))
    
    # ========================================================================
    # 9. FILESYSTEM STATS
    # ========================================================================
    
    async def get_filesystem_stats(self, partition: str) -> FilesystemStats:
        """Get filesystem metadata using fsstat"""
        try:
            result = subprocess.run(
                ["fsstat", partition],
                capture_output=True,
                text=True,
                timeout=30,
                check=True
            )
            
            stats = FilesystemStats(filesystem_type="", message="OK")
            
            for line in result.stdout.split("\n"):
                if "File System Type" in line:
                    stats.filesystem_type = line.split(":")[-1].strip()
                elif "Block Size" in line:
                    try:
                        stats.block_size = int(line.split(":")[-1].strip())
                    except ValueError:
                        pass
                elif "Inode Count" in line or "Total Inodes" in line:
                    try:
                        stats.total_inodes = int(line.split(":")[-1].strip())
                    except ValueError:
                        pass
            
            return stats
        except Exception as e:
            return FilesystemStats(filesystem_type="", message=str(e))
    
    # ========================================================================
    # 10. LIST FILES
    # ========================================================================
    
    async def list_files(self, partition: str, path: str = "/") -> List[FileEntry]:
        """List files and directories using fls"""
        try:
            result = subprocess.run(
                ["fls", "-r", partition, path],
                capture_output=True,
                text=True,
                timeout=60,
                check=True
            )
            
            files: List[FileEntry] = []
            for line in result.stdout.split("\n"):
                line = line.strip()
                if not line:
                    continue
                
                # Parse fls output: [flags] inode name
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    allocated = not parts[0].startswith("d")
                    files.append(FileEntry(
                        name=parts[2],
                        inode=parts[1].rstrip(":"),
                        allocated=allocated
                    ))
            
            return files
        except Exception as e:
            raise RuntimeError(f"fls failed: {str(e)}")
    
    async def list_deleted_files(self, partition: str) -> List[FileEntry]:
        """List deleted files using fls -d"""
        try:
            result = subprocess.run(
                ["fls", "-d", partition],
                capture_output=True,
                text=True,
                timeout=60,
                check=True
            )
            
            deleted: List[FileEntry] = []
            for line in result.stdout.split("\n"):
                line = line.strip()
                if not line:
                    continue
                
                parts = line.split(None, 2)
                if len(parts) >= 3:
                    deleted.append(FileEntry(
                        name=parts[2],
                        inode=parts[1].rstrip(":"),
                        allocated=False
                    ))
            
            return deleted
        except Exception as e:
            raise RuntimeError(f"fls -d failed: {str(e)}")
    
    # ========================================================================
    # 11. EXTRACT BY INODE
    # ========================================================================
    
    async def extract_file_by_inode(self, partition: str, inode: str, output_path: str) -> MountResult:
        """Extract file by inode number using icat"""
        try:
            result = subprocess.run(
                ["icat", partition, inode],
                capture_output=True,
                timeout=300
            )
            
            if result.returncode != 0:
                return MountResult(status="error", mount_point=output_path, message="icat failed")
            
            with open(output_path, "wb") as f:
                f.write(result.stdout)
            
            return MountResult(status="success", mount_point=output_path, message=f"File extracted to {output_path}")
        except Exception as e:
            return MountResult(status="error", mount_point=output_path, message=str(e))
    
    async def get_inode_stats(self, partition: str, inode: str) -> InodeStats:
        """Get inode metadata using istat"""
        try:
            result = subprocess.run(
                ["istat", partition, inode],
                capture_output=True,
                text=True,
                timeout=30,
                check=True
            )
            
            stats = InodeStats(
                inode=inode,
                allocated=True,
                mac_times={},
                message="OK"
            )
            
            for line in result.stdout.split("\n"):
                if "Size" in line and "Allocated" not in line:
                    try:
                        stats.size = int(line.split(":")[-1].strip())
                    except ValueError:
                        pass
                elif "Allocated" in line:
                    stats.allocated = "Yes" in line
                elif "Accessed" in line or "Modified" in line or "Changed" in line or "Created" in line:
                    key = line.split(":")[0].strip().lower()
                    value = line.split(":", 1)[-1].strip()
                    stats.mac_times[key] = value
            
            return stats
        except Exception as e:
            return InodeStats(inode=inode, allocated=False, mac_times={}, message=str(e))
    
    async def find_inode_by_filename(self, partition: str, filename: str) -> Optional[str]:
        """Find inode for a filename using ffind"""
        try:
            result = subprocess.run(
                ["ffind", partition, filename],
                capture_output=True,
                text=True,
                timeout=30,
                check=True
            )
            
            for line in result.stdout.split("\n"):
                if line.strip():
                    return line.strip().split()[0]
            
            return None
        except Exception as e:
            raise RuntimeError(f"ffind failed: {str(e)}")
    
    # ========================================================================
    # 12. LIST INODES
    # ========================================================================
    
    async def list_inodes(self, partition: str, include_deleted: bool = True) -> List[InodeStats]:
        """List inodes using ils"""
        try:
            cmd = ["ils", partition]
            if include_deleted:
                cmd.insert(1, "-a")
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                check=True
            )
            
            inodes: List[InodeStats] = []
            for line in result.stdout.split("\n"):
                line = line.strip()
                if not line or line.startswith("|"):
                    continue
                
                parts = line.split("|")
                if len(parts) >= 2:
                    inode_num = parts[0].strip()
                    allocated = not line.startswith("d")
                    inodes.append(InodeStats(
                        inode=inode_num,
                        allocated=allocated,
                        mac_times={},
                        message="OK"
                    ))
            
            return inodes[:1000]  # Limit to 1000 for context window
        except Exception as e:
            raise RuntimeError(f"ils failed: {str(e)}")
    
    # ========================================================================
    # 13. EXTRACT UNALLOCATED BLOCKS
    # ========================================================================
    
    async def extract_unallocated_blocks(self, partition: str, output_path: str) -> MountResult:
        """Extract unallocated blocks using blkls"""
        try:
            with open(output_path, "wb") as f:
                result = subprocess.run(
                    ["blkls", "-u", partition],
                    capture_output=True,
                    timeout=600
                )
                f.write(result.stdout)
            
            return MountResult(
                status="success",
                mount_point=output_path,
                message=f"Unallocated blocks extracted to {output_path}"
            )
        except Exception as e:
            return MountResult(status="error", mount_point=output_path, message=str(e))
    
    # ========================================================================
    # 14. BULK RECOVER FILES
    # ========================================================================
    
    async def recover_allocated_files(self, partition: str, output_dir: str) -> CarveResult:
        """Recover allocated files using tsk_recover"""
        try:
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            
            result = subprocess.run(
                ["tsk_recover", "-e", partition, str(output_path)],
                capture_output=True,
                text=True,
                timeout=3600
            )
            
            recovered_count = len(list(output_path.rglob("*")))
            
            return CarveResult(
                status="success" if result.returncode == 0 else "error",
                recovered_count=recovered_count,
                output_directory=str(output_path),
                message=result.stdout or result.stderr
            )
        except Exception as e:
            return CarveResult(status="error", recovered_count=0, output_directory=output_dir, message=str(e))
    
    async def recover_all_files(self, partition: str, output_dir: str) -> CarveResult:
        """Recover all files (allocated and unallocated)"""
        try:
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            
            result = subprocess.run(
                ["tsk_recover", partition, str(output_path)],
                capture_output=True,
                text=True,
                timeout=3600
            )
            
            recovered_count = len(list(output_path.rglob("*")))
            
            return CarveResult(
                status="success" if result.returncode == 0 else "error",
                recovered_count=recovered_count,
                output_directory=str(output_path),
                message=result.stdout or result.stderr
            )
        except Exception as e:
            return CarveResult(status="error", recovered_count=0, output_directory=output_dir, message=str(e))
    
    # ========================================================================
    # 15. GENERATE TIMELINE
    # ========================================================================
    
    async def generate_bodyfile(self, partition: str, output_file: str) -> TimelineResult:
        """Generate bodyfile using fls for timeline generation"""
        try:
            with open(output_file, "w") as f:
                result = subprocess.run(
                    ["fls", "-r", "-m", "/", partition],
                    capture_output=True,
                    text=True,
                    timeout=600
                )
                f.write(result.stdout)
            
            entry_count = len(open(output_file).readlines())
            
            return TimelineResult(
                status="success",
                total_entries=entry_count,
                output_file=output_file,
                message=f"Generated {entry_count} timeline entries"
            )
        except Exception as e:
            return TimelineResult(status="error", total_entries=0, output_file=output_file, message=str(e))
    
    async def generate_timeline(self, bodyfile: str, output_file: str) -> TimelineResult:
        """Generate human-readable timeline using mactime"""
        try:
            result = subprocess.run(
                ["mactime", "-b", bodyfile, "-d"],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            with open(output_file, "w") as f:
                f.write(result.stdout)
            
            entry_count = len(open(output_file).readlines())
            
            return TimelineResult(
                status="success",
                total_entries=entry_count,
                output_file=output_file,
                message=f"Generated timeline with {entry_count} entries"
            )
        except Exception as e:
            return TimelineResult(status="error", total_entries=0, output_file=output_file, message=str(e))
    
    # ========================================================================
    # 16. CARVING (already in carving.py, but included here for completeness)
    # ========================================================================
    
    async def carve_bulk_extractor(self, image: str, output_dir: str, features: Optional[List[str]] = None) -> CarveResult:
        """Carve artifacts using bulk_extractor"""
        try:
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            
            cmd = ["sudo", "bulk_extractor", "-o", str(output_path), image]
            if features:
                for feature in features:
                    cmd.extend(["-e", feature])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            
            return CarveResult(
                status="success" if result.returncode == 0 else "error",
                recovered_count=0,
                output_directory=str(output_path),
                message="Carving complete"
            )
        except Exception as e:
            return CarveResult(status="error", recovered_count=0, output_directory=output_dir, message=str(e))
    
    async def carve_photorec(self, image: str, output_dir: str) -> CarveResult:
        """Carve files by signature using photorec"""
        try:
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
            
            # photorec requires interactive input, so we use a wrapper script
            result = subprocess.run(
                ["photorec", "/d", str(output_path), "/fullcarving", "/verbose", image],
                capture_output=True,
                text=True,
                timeout=3600
            )
            
            recovered_count = len(list(output_path.rglob("*")))
            
            return CarveResult(
                status="success" if result.returncode == 0 else "error",
                recovered_count=recovered_count,
                output_directory=str(output_path),
                message=result.stdout or result.stderr
            )
        except Exception as e:
            return CarveResult(status="error", recovered_count=0, output_directory=output_dir, message=str(e))
    
    # ========================================================================
    # 17. HASH VERIFICATION
    # ========================================================================
    
    async def compute_file_hash(self, file_path: str) -> dict[str, Optional[str]]:
        """Compute MD5 and SHA256 for a file"""
        try:
            md5_result = subprocess.run(
                ["md5sum", file_path],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            sha256_result = subprocess.run(
                ["sha256sum", file_path],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            return {
                "md5": md5_result.stdout.split()[0] if md5_result.returncode == 0 else None,
                "sha256": sha256_result.stdout.split()[0] if sha256_result.returncode == 0 else None
            }
        except Exception as e:
            raise RuntimeError(f"Hash computation failed: {str(e)}")
    
    async def generate_hash_manifest(self, directory: str, output_file: str) -> HashManifest:
        """Generate hash manifest for directory"""
        try:
            result = subprocess.run(
                ["find", directory, "-type", "f", "-exec", "sha256sum", "{}", "+"],
                capture_output=True,
                text=True,
                timeout=3600
            )
            
            with open(output_file, "w") as f:
                f.write(result.stdout)
            
            file_count = len(result.stdout.strip().split("\n"))
            
            return HashManifest(
                status="success",
                file_count=file_count,
                output_file=output_file,
                message=f"Generated hashes for {file_count} files"
            )
        except Exception as e:
            return HashManifest(status="error", file_count=0, output_file=output_file, message=str(e))
    
    # ========================================================================
    # HELPERS
    # ========================================================================
    
    def _parse_ewfinfo(self, output: str) -> ImageMetadata:
        """Parse ewfinfo output"""
        metadata = ImageMetadata(image_path=str(self.image_path), image_type="", media_size_bytes=None)
        
        for line in output.split("\n"):
            line = line.strip()
            if not line or ":" not in line:
                continue
            
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            
            if "md5" in key:
                metadata.md5 = value
            elif "sha1" in key:
                metadata.sha1 = value
            elif "acquisition" in key and "date" in key:
                metadata.acquisition_date = value
            elif "sector count" in key:
                try:
                    metadata.sector_count = int(value)
                except ValueError:
                    pass
            elif "bytes per sector" in key:
                try:
                    metadata.bytes_per_sector = int(value)
                except ValueError:
                    pass
            elif "image type" in key:
                metadata.image_type = value
            elif "notes" in key:
                metadata.notes = value
        
        return metadata
    
    def parse_ewfverify_output(self, output: str, metadata: ImageMetadata) -> ImageVerificationResult:
        """Parse ewfverify output"""
        calculated_md5 = None
        for line in output.split("\n"):
            if "MD5" in line:
                try:
                    calculated_md5 = line.split(":")[-1].strip()
                except ValueError:
                    pass
        
        hash_valid = (calculated_md5 == metadata.md5) if metadata.md5 else False
        
        return ImageVerificationResult(
            image_path=str(self.image_path),
            status="success" if hash_valid else "failed",
            hash_valid=hash_valid,
            calculated_md5=calculated_md5,
            stored_md5=metadata.md5,
            message=output,
            metadata=metadata
        )
