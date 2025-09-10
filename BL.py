#!/usr/bin/env python3
"""
Enhanced EXE File Extractor for Linux
Extracts contents of exe files with comprehensive logging and multiple extraction methods
"""

import os
import sys
import zipfile
import subprocess
import tkinter as tk
from tkinter import filedialog, messagebox, ttk, scrolledtext
from pathlib import Path
import tempfile
import struct
import shutil
import datetime
import traceback
import threading
import rarfile
import py7zr
import magic

class ExeExtractor:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Enhanced EXE File Extractor")
        self.root.geometry("800x600")
        self.root.resizable(True, True)

        # Log storage
        self.log_entries = []

        # Center the window
        self.center_window()

        # Create GUI elements
        self.create_widgets()

        # Log initial status
        self.log("EXE Extractor initialized", "INFO")
        self.check_dependencies()

    def center_window(self):
        """Center the window on screen"""
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() // 2) - (800 // 2)
        y = (self.root.winfo_screenheight() // 2) - (600 // 2)
        self.root.geometry(f"800x600+{x}+{y}")

    def create_widgets(self):
        """Create the GUI widgets"""
        # Main container
        main_container = ttk.PanedWindow(self.root, orient=tk.VERTICAL)
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Top frame for controls
        top_frame = ttk.Frame(main_container)
        main_container.add(top_frame, weight=1)

        # Title label
        title_label = ttk.Label(top_frame, text="Enhanced EXE File Extractor",
                               font=("Arial", 16, "bold"))
        title_label.pack(pady=(0, 10))

        # Instructions
        instructions = ttk.Label(top_frame,
                                text="Select an EXE file to extract its contents",
                                font=("Arial", 10))
        instructions.pack(pady=(0, 10))

        # Button frame
        button_frame = ttk.Frame(top_frame)
        button_frame.pack(pady=10)

        # File selection button
        self.select_button = ttk.Button(button_frame, text="Select EXE File",
                                       command=self.select_file, width=20)
        self.select_button.pack(side=tk.LEFT, padx=5)

        # Copy log button
        self.copy_log_button = ttk.Button(button_frame, text="Copy Log to Clipboard",
                                         command=self.copy_log, width=20)
        self.copy_log_button.pack(side=tk.LEFT, padx=5)

        # Clear log button
        self.clear_log_button = ttk.Button(button_frame, text="Clear Log",
                                          command=self.clear_log, width=15)
        self.clear_log_button.pack(side=tk.LEFT, padx=5)

        # Progress bar
        self.progress = ttk.Progressbar(top_frame, mode='indeterminate')
        self.progress.pack(fill=tk.X, padx=20, pady=(10, 0))
        self.progress.pack_forget()  # Hide initially

        # Status label
        self.status_label = ttk.Label(top_frame, text="Ready to extract files")
        self.status_label.pack(pady=(10, 0))

        # Log frame
        log_frame = ttk.LabelFrame(main_container, text="Extraction Log", padding=10)
        main_container.add(log_frame, weight=3)

        # Log text area with scrollbar
        self.log_text = scrolledtext.ScrolledText(log_frame, wrap=tk.WORD,
                                                  width=80, height=20,
                                                  font=("Courier", 9))
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Configure tags for colored log entries
        self.log_text.tag_config("INFO", foreground="black")
        self.log_text.tag_config("SUCCESS", foreground="green")
        self.log_text.tag_config("WARNING", foreground="orange")
        self.log_text.tag_config("ERROR", foreground="red")
        self.log_text.tag_config("DEBUG", foreground="blue")

    def log(self, message, level="INFO"):
        """Add a log entry with timestamp"""
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{timestamp}] [{level}] {message}"

        # Store in log list
        self.log_entries.append(log_entry)

        # Display in text widget
        self.log_text.insert(tk.END, log_entry + "\n", level)
        self.log_text.see(tk.END)
        self.root.update()

        # Also print to console
        print(log_entry)

    def copy_log(self):
        """Copy entire log to clipboard"""
        log_content = "\n".join(self.log_entries)
        self.root.clipboard_clear()
        self.root.clipboard_append(log_content)
        messagebox.showinfo("Log Copied", "Log has been copied to clipboard!")

    def clear_log(self):
        """Clear the log display"""
        self.log_text.delete(1.0, tk.END)
        self.log_entries = []
        self.log("Log cleared", "INFO")

    def check_dependencies(self):
        """Check for available extraction tools"""
        self.log("Checking available extraction tools...", "INFO")

        tools = {
            '7z': ['7z', '7za', 'p7zip'],
            'unrar': ['unrar', 'rar'],
            'cabextract': ['cabextract'],
            'unzip': ['unzip'],
            'wine': ['wine'],
            'innoextract': ['innoextract'],
            'msiextract': ['msiextract'],
            'unshield': ['unshield']
        }

        available = []
        missing = []

        for tool_name, commands in tools.items():
            found = False
            for cmd in commands:
                if shutil.which(cmd):
                    available.append(cmd)
                    found = True
                    break
            if not found:
                missing.append(tool_name)

        if available:
            self.log(f"Available tools: {', '.join(available)}", "SUCCESS")
        if missing:
            self.log(f"Missing tools (consider installing): {', '.join(missing)}", "WARNING")
            self.log("Install with: sudo apt install unrar p7zip-full cabextract unzip innoextract msitools unshield", "WARNING")

    def analyze_exe_file(self, file_path):
        """Analyze the EXE file to determine its type"""
        self.log(f"Analyzing file: {file_path}", "INFO")

        try:
            # Get file size
            file_size = os.path.getsize(file_path)
            self.log(f"File size: {file_size:,} bytes", "INFO")

            # Try to determine file type using magic
            try:
                import magic
                mime = magic.Magic(mime=True)
                file_type = mime.from_file(file_path)
                self.log(f"MIME type: {file_type}", "INFO")
            except:
                self.log("Could not determine MIME type (python-magic not installed)", "WARNING")

            # Check PE headers
            with open(file_path, 'rb') as f:
                # Check for MZ header
                mz_header = f.read(2)
                if mz_header == b'MZ':
                    self.log("Valid PE executable (MZ header found)", "INFO")

                    # Check for self-extracting archive signatures
                    f.seek(0)
                    file_content = f.read(min(1024*1024, file_size))  # Read first 1MB

                    signatures = {
                        b'Rar!': 'RAR archive',
                        b'PK\x03\x04': 'ZIP archive',
                        b'7z\xBC\xAF': '7-Zip archive',
                        b'MSCF': 'Microsoft Cabinet',
                        b'Inno Setup': 'Inno Setup installer',
                        b'Nullsoft': 'NSIS installer',
                        b'InstallShield': 'InstallShield installer',
                        b'!<arch>': 'Archive file',
                        b'SZDD': 'MS-DOS compressed',
                        b'ISc(': 'InstallShield CAB',
                        b'MZ\x90\x00\x03': 'Self-extracting ZIP'
                    }

                    for sig, desc in signatures.items():
                        if sig in file_content:
                            self.log(f"Detected: {desc}", "SUCCESS")
                            return desc

                else:
                    self.log(f"Not a standard PE file (header: {mz_header})", "WARNING")

        except Exception as e:
            self.log(f"Error analyzing file: {str(e)}", "ERROR")

        return "Unknown"

    def select_file(self):
        """Open file dialog to select exe file"""
        file_path = filedialog.askopenfilename(
            title="Select EXE file to extract",
            filetypes=[
                ("Executable files", "*.exe;*.EXE"),
                ("MSI files", "*.msi;*.MSI"),
                ("All files", "*.*")
            ],
            initialdir=os.path.expanduser("~")
        )

        if file_path:
            # Run extraction in a separate thread to keep GUI responsive
            threading.Thread(target=self.extract_file, args=(file_path,), daemon=True).start()

    def update_status(self, message):
        """Update the status label"""
        self.status_label.config(text=message)
        self.root.update()

    def show_progress(self, show=True):
        """Show or hide the progress bar"""
        if show:
            self.progress.pack(fill=tk.X, padx=20, pady=(10, 0))
            self.progress.start()
        else:
            self.progress.stop()
            self.progress.pack_forget()

    def extract_with_method(self, method_name, method_func, file_path, extract_dir):
        """Generic extraction method wrapper with logging"""
        self.log(f"Trying extraction method: {method_name}", "INFO")
        try:
            result = method_func(file_path, extract_dir)
            if result:
                self.log(f"✓ {method_name} succeeded", "SUCCESS")
            else:
                self.log(f"✗ {method_name} failed", "WARNING")
            return result
        except Exception as e:
            self.log(f"✗ {method_name} error: {str(e)}", "ERROR")
            return False

    def extract_with_zipfile(self, file_path, extract_dir):
        """Try to extract using Python's zipfile module"""
        try:
            with zipfile.ZipFile(file_path, 'r') as zip_ref:
                file_list = zip_ref.namelist()
                self.log(f"Found {len(file_list)} files in ZIP structure", "DEBUG")
                zip_ref.extractall(extract_dir)
            return True
        except zipfile.BadZipFile:
            self.log("Not a valid ZIP file", "DEBUG")
            return False
        except Exception as e:
            self.log(f"ZIP extraction error: {str(e)}", "DEBUG")
            return False

    def extract_with_7zip(self, file_path, extract_dir):
        """Try to extract using 7zip with various options"""
        for cmd in ['7z', '7za', 'p7zip']:
            if shutil.which(cmd):
                try:
                    # Try standard extraction
                    result = subprocess.run(
                        [cmd, 'x', file_path, f'-o{extract_dir}', '-y', '-bso0', '-bsp0'],
                        capture_output=True, text=True, timeout=60
                    )
                    if result.returncode == 0:
                        return True

                    # Try with password (empty password for SFX)
                    result = subprocess.run(
                        [cmd, 'x', file_path, f'-o{extract_dir}', '-y', '-p', '-bso0', '-bsp0'],
                        capture_output=True, text=True, timeout=60
                    )
                    if result.returncode == 0:
                        return True

                except subprocess.TimeoutExpired:
                    self.log("7zip extraction timed out", "WARNING")
                except Exception as e:
                    self.log(f"7zip error with {cmd}: {str(e)}", "DEBUG")
        return False

    def extract_with_unrar(self, file_path, extract_dir):
        """Try to extract using unrar"""
        for cmd in ['unrar', 'rar']:
            if shutil.which(cmd):
                try:
                    result = subprocess.run(
                        [cmd, 'x', '-y', file_path, extract_dir],
                        capture_output=True, text=True, timeout=60
                    )
                    if result.returncode == 0:
                        return True
                except Exception as e:
                    self.log(f"unrar error: {str(e)}", "DEBUG")
        return False

    def extract_with_cabextract(self, file_path, extract_dir):
        """Try to extract using cabextract"""
        if shutil.which('cabextract'):
            try:
                result = subprocess.run(
                    ['cabextract', '-d', extract_dir, file_path],
                    capture_output=True, text=True, timeout=60
                )
                if result.returncode == 0:
                    return True
            except Exception as e:
                self.log(f"cabextract error: {str(e)}", "DEBUG")
        return False

    def extract_with_innoextract(self, file_path, extract_dir):
        """Try to extract Inno Setup installers"""
        if shutil.which('innoextract'):
            try:
                result = subprocess.run(
                    ['innoextract', file_path, '-d', extract_dir, '-s'],
                    capture_output=True, text=True, timeout=60
                )
                if result.returncode == 0:
                    return True
            except Exception as e:
                self.log(f"innoextract error: {str(e)}", "DEBUG")
        return False

    def extract_with_msiextract(self, file_path, extract_dir):
        """Try to extract MSI files"""
        if shutil.which('msiextract'):
            try:
                result = subprocess.run(
                    ['msiextract', file_path, '-C', extract_dir],
                    capture_output=True, text=True, timeout=60
                )
                if result.returncode == 0:
                    return True
            except Exception as e:
                self.log(f"msiextract error: {str(e)}", "DEBUG")
        return False

    def extract_with_unshield(self, file_path, extract_dir):
        """Try to extract InstallShield archives"""
        if shutil.which('unshield'):
            try:
                result = subprocess.run(
                    ['unshield', 'x', file_path, '-d', extract_dir],
                    capture_output=True, text=True, timeout=60
                )
                if result.returncode == 0:
                    return True
            except Exception as e:
                self.log(f"unshield error: {str(e)}", "DEBUG")
        return False

    def extract_with_binwalk(self, file_path, extract_dir):
        """Try to extract embedded files using binwalk"""
        if shutil.which('binwalk'):
            try:
                result = subprocess.run(
                    ['binwalk', '-e', '-C', extract_dir, file_path],
                    capture_output=True, text=True, timeout=120
                )
                # Check if binwalk extracted anything
                extracted_dir = Path(extract_dir) / f"_{Path(file_path).name}.extracted"
                if extracted_dir.exists() and any(extracted_dir.iterdir()):
                    # Move extracted files to main directory
                    for item in extracted_dir.iterdir():
                        shutil.move(str(item), extract_dir)
                    extracted_dir.rmdir()
                    return True
            except Exception as e:
                self.log(f"binwalk error: {str(e)}", "DEBUG")
        return False

    def extract_resources_manually(self, file_path, extract_dir):
        """Try to extract PE resources manually"""
        try:
            import pefile
            self.log("Attempting PE resource extraction", "INFO")

            pe = pefile.PE(file_path)

            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                resource_count = 0
                for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    for resource_id in resource_type.directory.entries:
                        for resource_lang in resource_id.directory.entries:
                            data = pe.get_data(resource_lang.data.struct.OffsetToData,
                                             resource_lang.data.struct.Size)

                            # Save resource to file
                            resource_name = f"resource_{resource_count:04d}.bin"
                            resource_path = Path(extract_dir) / resource_name
                            with open(resource_path, 'wb') as f:
                                f.write(data)
                            resource_count += 1

                if resource_count > 0:
                    self.log(f"Extracted {resource_count} PE resources", "SUCCESS")
                    return True

        except ImportError:
            self.log("pefile module not installed (pip install pefile)", "WARNING")
        except Exception as e:
            self.log(f"PE resource extraction error: {str(e)}", "DEBUG")
        return False

    def extract_file(self, file_path):
        """Extract the selected exe file with comprehensive methods"""
        try:
            # Show progress
            self.show_progress(True)
            self.update_status("Analyzing and extracting file...")

            # Clear previous log entries for this extraction
            self.log("="*60, "INFO")
            self.log(f"Starting extraction for: {file_path}", "INFO")

            # Get file info
            file_path = Path(file_path)
            file_name = file_path.stem
            parent_dir = file_path.parent

            # Analyze the file
            file_type = self.analyze_exe_file(str(file_path))

            # Create extraction directory
            extract_dir = parent_dir / f"{file_name}_extracted"
            extract_dir.mkdir(exist_ok=True)
            self.log(f"Extraction directory: {extract_dir}", "INFO")

            # Try different extraction methods
            extraction_methods = [
                ("ZIP (Python zipfile)", self.extract_with_zipfile),
                ("7-Zip", self.extract_with_7zip),
                ("RAR", self.extract_with_unrar),
                ("Cabinet (CAB)", self.extract_with_cabextract),
                ("Inno Setup", self.extract_with_innoextract),
                ("MSI", self.extract_with_msiextract),
                ("InstallShield", self.extract_with_unshield),
                ("Binwalk (embedded files)", self.extract_with_binwalk),
                ("PE Resources", self.extract_resources_manually),
            ]

            extracted = False
            successful_method = None

            for method_name, method_func in extraction_methods:
                if self.extract_with_method(method_name, method_func, str(file_path), str(extract_dir)):
                    extracted = True
                    successful_method = method_name
                    break

            self.show_progress(False)

            if extracted:
                # Count extracted files
                file_count = sum(1 for _ in extract_dir.rglob('*') if _.is_file())

                self.log("="*60, "INFO")
                self.log(f"EXTRACTION SUCCESSFUL!", "SUCCESS")
                self.log(f"Method used: {successful_method}", "SUCCESS")
                self.log(f"Files extracted: {file_count}", "SUCCESS")
                self.log(f"Location: {extract_dir}", "SUCCESS")

                success_msg = (f"Successfully extracted {file_count} files!\n\n"
                             f"Method: {successful_method}\n"
                             f"Location: {extract_dir}\n\n"
                             f"Check the log for details.")

                messagebox.showinfo("Extraction Complete", success_msg)
                self.update_status(f"Extracted {file_count} files successfully")

                # Ask if user wants to open the directory
                if messagebox.askyesno("Open Directory",
                                     "Would you like to open the extracted directory?"):
                    try:
                        subprocess.run(['xdg-open', str(extract_dir)])
                    except:
                        try:
                            subprocess.run(['nautilus', str(extract_dir)])
                        except:
                            self.log("Could not open file manager", "WARNING")
            else:
                self.log("="*60, "INFO")
                self.log("EXTRACTION FAILED - All methods unsuccessful", "ERROR")
                self.log("Possible reasons:", "INFO")
                self.log("• File is encrypted or password-protected", "INFO")
                self.log("• File is a compiled executable (not an archive)", "INFO")
                self.log("• File is corrupted", "INFO")
                self.log("• Unsupported archive format", "INFO")
                self.log("• Missing extraction tools", "INFO")

                error_msg = ("Could not extract the file.\n\n"
                           "Check the log for detailed information.\n"
                           "You can copy the log to clipboard for further analysis.\n\n"
                           "Try installing additional tools:\n"
                           "sudo apt install unrar p7zip-full cabextract\n"
                           "sudo apt install innoextract msitools unshield binwalk")

                messagebox.showerror("Extraction Failed", error_msg)
                self.update_status("Extraction failed - check log for details")

                # Clean up empty directory
                try:
                    if not any(extract_dir.iterdir()):
                        extract_dir.rmdir()
                        self.log("Cleaned up empty extraction directory", "INFO")
                except:
                    pass

        except PermissionError as e:
            self.show_progress(False)
            self.log(f"Permission denied: {str(e)}", "ERROR")
            messagebox.showerror("Permission Error",
                               "Permission denied. Check file permissions and try again.")
            self.update_status("Permission denied")

        except Exception as e:
            self.show_progress(False)
            self.log(f"Unexpected error: {str(e)}", "ERROR")
            self.log(f"Traceback: {traceback.format_exc()}", "ERROR")
            messagebox.showerror("Error", f"An unexpected error occurred:\n{str(e)}\n\nCheck the log for details.")
            self.update_status("Error occurred - check log")

    def run(self):
        """Start the GUI application"""
        self.root.mainloop()

def main():
    """Main function"""
    # Check if we're running on Linux
    if sys.platform != 'linux':
        print("Warning: This program is designed for Linux systems.")
        print("Some extraction methods may not work on other platforms.")

    # Create and run the extractor
    extractor = ExeExtractor()
    extractor.run()

if __name__ == "__main__":
    main()
