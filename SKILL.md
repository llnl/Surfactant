# Surfactant SBOM Generation Skill

## Purpose
Help users create Surfactant configuration files and generate Software Bill of Materials (SBOMs) with accurate nesting of archives and install paths.

## When to Use This Skill
- User wants to generate an SBOM using Surfactant
- User needs help creating a Surfactant context configuration file
- User is confused about extractPaths, installPrefix, or archive nesting
- User wants to scan software, containers, or extracted archives
- User needs to understand SBOM relationships (Contains, Uses)

## Prerequisites
- Surfactant installed: `pipx install surfactant[macho]` (macOS) or `pipx install surfactant` (Linux/Windows)
- Python >= 3.10
- Sample software/files to scan

## Key Concepts

### 1. Specimen Context File
A JSON configuration file that tells Surfactant what to analyze and how to structure the SBOM.

**Required fields:**
- `extractPaths`: Where the files to scan are currently located
- `archive` (optional): The original archive file (zip, tar.gz, etc.)
- `installPrefix` (optional): Where files would be installed on a real system

### 2. Install Prefix vs Extract Paths
- **extractPaths**: Where files ARE right now (temporary extraction location)
- **installPrefix**: Where files WOULD BE on a deployed system

**Example:**
```json
{
  "extractPaths": ["/home/user/extracted/myapp"],
  "installPrefix": "/usr/local/"
}
```
Result: Files in `/home/user/extracted/myapp/bin/app` are recorded as installed at `/usr/local/bin/app`

### 3. Archive Nesting
When you have an archive file (zip, tar.gz, etc.), Surfactant creates:
- A software entry for the archive itself
- Software entries for files inside
- "Contains" relationships linking archive → files

### 4. Relationships
- **Contains**: Archive contains files, or parent contains children
- **Uses**: Binary depends on library (e.g., executable uses .so/.dll)

## Common Patterns

### Pattern 1: Simple Directory Scan
**Use case:** Just scan a folder, no special configuration needed

```bash
surfactant generate /path/to/software output.json
```

**When to use:** Quick scans, testing, single directory

### Pattern 2: Archive with Proper Nesting
**Use case:** You have a .tar.gz or .zip and want to track it as the container

**Context file:**
```json
[
  {
    "archive": "/home/samples/myapp.tar.gz",
    "extractPaths": ["/home/samples/myapp"],
    "installPrefix": "/"
  }
]
```

**Result SBOM structure:**
- Entry for `myapp.tar.gz` (the archive)
- Entries for files inside
- `installPath` reflects real system paths (`/bin/`, `/lib/`)
- `containerPath` shows location within archive

### Pattern 3: Multiple Related Archives
**Use case:** Main software + plugins, or related components

**Context file:**
```json
[
  {
    "archive": "/home/samples/main.tar.gz",
    "extractPaths": ["/home/samples/main"],
    "installPrefix": "/"
  },
  {
    "archive": "/home/samples/plugin.tar.gz",
    "extractPaths": ["/home/samples/plugin"],
    "installPrefix": "/"
  }
]
```

**Result:** Separate "Contains" trees, but "Uses" relationships connect them

### Pattern 4: Filtered File Types
**Use case:** Only include specific file extensions

**Context file:**
```json
[
  {
    "extractPaths": ["/home/samples/myapp"],
    "omitUnrecognizedTypes": true,
    "includeFileExts": [".so", ".dll", ".exe", ".dylib"]
  }
]
```

## Platform-Specific Considerations

### macOS
- Use `surfactant[macho]` installation for .app bundle support
- Common installPrefix: `/Applications/`, `/usr/local/`
- File extensions: `.dylib`, `.app`, `.framework`

### Linux
- **Case sensitive** filesystem: `File.txt` ≠ `file.txt`
- Common installPrefix: `/usr/`, `/usr/local/`, `/opt/`
- File extensions: `.so`, `.elf`

### Windows
- **Case insensitive** filesystem: `File.txt` = `file.txt`
- Use forward slashes `/` in JSON paths, not backslashes
- Common installPrefix: `C:/Program Files/`, `C:/Windows/`
- File extensions: `.dll`, `.exe`

### Cross-Platform Warning
⚠️ **Case Sensitivity Issue**: SBOMs generated on Windows may have path conflicts on Linux due to case differences. Best practice:
- Use lowercase paths when possible
- Document the platform where SBOM was generated
- Test on target platform if deploying cross-platform

## Step-by-Step Workflow

### For Simple Scans:
1. Identify what to scan (directory or file)
2. Run: `surfactant generate /path/to/scan output.json`
3. Done! SBOM saved to `output.json`

### For Archive-Based Scans:
1. Extract the archive to a temporary location
2. Create context JSON file with:
   - `archive`: Full path to original archive
   - `extractPaths`: Where you extracted it
   - `installPrefix`: Where it installs on real systems
3. Save as `config.json`
4. Run: `surfactant generate config.json output.json`
5. Review the SBOM

### Using the TUI:
1. Launch: `surfactant tui`
2. Navigate to "Context" tab to build config file visually
3. Navigate to "Generate" tab
4. Fill in Specimen Context path
5. Fill in SBOM Output File path
6. Click "Generate SBOM"

## Troubleshooting

### "No such file or directory"
- Check that extractPaths exist
- Use absolute paths, not relative
- Ensure files aren't on unmounted drives

### "Cannot determine file type"
- File may be corrupted or unknown format
- Use `includeFileExts` to force inclusion
- Or use `omitUnrecognizedTypes: true` to skip

### Missing Relationships
- Ensure `--skip_relationships` is NOT used
- Provide installPrefix so Surfactant can resolve paths
- Check that binaries are recognized file types

### Wrong Install Paths in SBOM
- Verify installPrefix matches actual deployment location
- Remember: installPrefix + relative path from extractPaths = final install path
- Use `/` for root-level installs

## Advanced Options

### Command Line Flags:
- `--skip_gather`: Skip file gathering (use existing data)
- `--skip_relationships`: Don't generate Uses/Contains relationships
- `--skip_install_path`: Don't include install paths
- `--author_name` / `--author_type`: Set SBOM author info
- `--output_format`: Change output format (requires plugin)

### Context File Options:
- `omitUnrecognizedTypes`: Skip unknown file types
- `includeFileExts`: Force include specific extensions
- `excludeFileExts`: Force exclude specific extensions
- `skipProcessingArchive`: Only create basic entry for archive

## Examples

### Example 1: Scan macOS Application
```bash
surfactant generate /Applications/Calculator.app calculator_sbom.json
```

### Example 2: Linux tar.gz with Context
**config.json:**
```json
[
  {
    "archive": "/home/user/helics-3.0.tar.gz",
    "extractPaths": ["/home/user/helics-3.0"],
    "installPrefix": "/"
  }
]
```

**Command:**
```bash
surfactant generate config.json helics_sbom.json
```

### Example 3: Windows Installer (Extracted)
**config.json:**
```json
[
  {
    "archive": "C:/Downloads/myapp-installer.exe",
    "extractPaths": ["C:/Temp/myapp_extracted"],
    "installPrefix": "C:/Program Files/MyApp/"
  }
]
```

**Command:**
```bash
surfactant generate config.json myapp_sbom.json
```

## Best Practices

1. **Always use absolute paths** in context files
2. **Use forward slashes** (`/`) even on Windows
3. **Set installPrefix** to match real deployment for accurate paths
4. **Keep archive files** referenced in context JSON accessible
5. **Test on target platform** if generating cross-platform SBOMs
6. **Document platform and date** in SBOM metadata
7. **Use the TUI** for learning and creating complex configs
8. **Validate output** by checking a few sample entries in the SBOM

## Configuration via surfactant config

Users can set persistent options:
```bash
surfactant config core.author_name "Your Name"
surfactant config core.author_type organization
surfactant config docker.enable_docker_scout false
```

## Resources
- Documentation: https://llnl.github.io/Surfactant/
- GitHub: https://github.com/LLNL/Surfactant
- Example configs: `example-configs/` directory in repo

## Common Questions

**Q: Do I need to extract archives first?**
A: Yes, extract to scan contents. Reference original archive in context file.

**Q: What's the difference between installPath and containerPath?**
A: `installPath` is where the file installs on a system. `containerPath` is its location within an archive.

**Q: Can I merge multiple SBOMs?**
A: Yes, use the TUI's "Merge" tab or provide INPUT_SBOM parameter.

**Q: How do I handle Docker containers?**
A: Extract container layers, then treat like any other filesystem scan.

**Q: Why are my "Uses" relationships missing?**
A: Surfactant needs installPrefix to resolve dependencies. Without it, relationships may not be detected.
