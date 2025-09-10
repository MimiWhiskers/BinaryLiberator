================================================================================
                         BINARYLIBERATOR - INSTALL GUIDE
================================================================================

PURPOSE
-------
GUI program for simple extraction of files from Windows executables and installers 
on Linux systems. Extracts files to a folder named after the file in the same location.

================================================================================

⚠️ DISCLAIMER: This software was written by AI and has not been thoroughly tested.
Use at your own risk. Always backup important files before extraction attempts.
I only created this becuase i hate using wine just to get a file out of a execute, you been warn.

================================================================================

REQUIREMENTS
------------
Python 3.6+ with tkinter support

REQUIRED Python packages:
• rarfile (for RAR archive handling)
• py7zr (for 7-Zip archive handling)

OPTIONAL Python packages:
• python-magic (for better file type detection)
• pefile (for PE resource extraction)

System tools (installed via package manager):
• p7zip-full, unrar, cabextract, unzip, innoextract, msitools, unshield, binwalk

================================================================================

COPY & PASTE THESE 3 COMMANDS:

1. Install system tools:
sudo apt update && sudo apt install -y p7zip-full p7zip-rar unrar cabextract unzip innoextract msitools unshield binwalk python3-tk python3-pip

2. Install REQUIRED Python packages (won't work without these):
sudo pip3 install rarfile py7zr

3. Install OPTIONAL Python packages (for better file detection):
sudo pip3 install python-magic pefile

ALTERNATIVE: Use requirements.txt file:
pip3 install -r requirements.txt

VERIFY IT WORKS:
python3 -c "import rarfile, py7zr, tkinter; print('✓ Ready to use!')"


SUPPORTED FILE TYPES
--------------------
✓ Self-extracting ZIP archives
✓ Self-extracting RAR archives
✓ 7-Zip SFX executables
✓ Cabinet (CAB) installers
✓ Inno Setup installers
✓ NSIS installers
✓ InstallShield packages
✓ MSI installers
✓ Windows PE resources
✓ Embedded archives


FEATURES
--------
• 9+ different extraction methods
• Real-time colored log display
• Automatic file type detection
• Copy log to clipboard button
• Shows which tools are installed
• Keeps GUI responsive during extraction
• Cleans up empty folders automatically


SUPPORT
-------
There is no official support for this tool. You're welcome to submit bug reports, but don't expect them to be fixed.


