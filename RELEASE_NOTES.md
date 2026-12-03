# CZX Web Kit 1.0.1

This release adds Windows Command Prompt support while retaining the existing Linux and Android Termux workflows.

## Windows

- Run `install_windows.bat` once to create `.venv` and install dependencies.
- Run `czx.bat --help` to view available options.
- Run `czx.bat --version` to confirm the installed version.
- Run `czx.bat example.com --yes` only for a domain you own or are explicitly authorized to assess.

## Validation

The Python unit test suite completed successfully: 58 tests passed in the build environment.

The `.bat` scripts have been packaged but should still be smoke-tested on a real Windows 10/11 machine.
