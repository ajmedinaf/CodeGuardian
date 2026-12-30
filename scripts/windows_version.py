"""Write a PyInstaller Windows version resource from pyproject.toml.

SignPath Foundation requires PE metadata restrictions in its artifact
configuration, so the Windows executable must carry ProductName and
FileVersion. Usage: python scripts/windows_version.py <output-file>
"""

import pathlib
import sys
import tomllib

root = pathlib.Path(__file__).resolve().parent.parent
version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
parts = [int(piece) for piece in version.split(".")] + [0, 0, 0, 0]
quad = tuple(parts[:4])
template = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={quad}, prodvers={quad}),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'CodeGuardian'),
      StringStruct('FileDescription', 'CodeGuardian security review'),
      StringStruct('FileVersion', '{version}'),
      StringStruct('InternalName', 'codeguardian'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', 'codeguardian.exe'),
      StringStruct('ProductName', 'CodeGuardian'),
      StringStruct('ProductVersion', '{version}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
pathlib.Path(sys.argv[1]).write_text(template)
print(f"Wrote Windows version resource for {version}")
