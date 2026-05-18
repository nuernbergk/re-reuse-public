import re
from typing import TYPE_CHECKING

# Pattern to match auto-named functions: FUN_ followed by hex digits
auto_name_pattern = re.compile(r"^FUN_[0-9a-fA-F]+$")

if TYPE_CHECKING:
    from ghidra.framework.model import DomainFile, DomainFolder


def get_all_program_files(folder: DomainFolder) -> list[DomainFile]:
    """Recursively get all program files from a folder and its subfolders."""
    files: list[DomainFile] = []
    for file in folder.getFiles():
        files.append(file)
    for subfolder in folder.getFolders():
        files.extend(get_all_program_files(subfolder))
    return files
