# Password Manager

A Windows desktop password manager that stores vault entries in an encrypted
`.enc` file. The application is built with Python and Tkinter.

## Download for Windows

[Download the bundled Windows application](dist/password_manager.exe)

The bundled app is a standalone, windowed executable. It does not require
Python or a separate dependency installation.

## Running from source

### Requirements

- Python 3.9 or newer
- Tkinter (included with the standard Windows Python installer)
- Pip

Create a virtual environment and install the Python dependencies:

```powershell
cd path\to\password_manager_2026
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python password_manager.py
```

If PowerShell blocks virtual-environment activation, either use Command Prompt
(`.venv\Scripts\activate.bat`) or run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Create the Windows executable

The executable is bundled into a single file and has no console window.
It embeds `logo.ico` for the executable, title-bar, and taskbar icon.

From a Command Prompt or PowerShell terminal:

```powershell
cd path\to\password_manager_2026
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m PyInstaller --noconfirm --clean password_manager.spec
```

The result is:

```text
dist\password_manager.exe
```

To rebuild manually instead of using the spec file:

```powershell
python -m PyInstaller --noconfirm --clean --onefile --windowed --icon=logo.ico --add-data "logo.ico;." password_manager.py
```

The executable name will be `password_manager.exe` unless `--name` is supplied.

## Updating requirements

Update `requirements.txt`, then reinstall dependencies:

```powershell
python -m pip install -r requirements.txt
```

Pin or constrain versions as needed for reproducible builds. Keep runtime
dependencies in `requirements.txt`; Tkinter is a Python standard-library
component and is not installed through Pip.
