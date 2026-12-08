"""Compatibility entry point for the historical offline migration tool.

Use `libraries.historical.migrations.privacy_migrate` for new imports.
"""
from libraries.historical.migrations.privacy_migrate import main,migrate,wrap_file


if __name__=='__main__':main()
