if __package__:  # imported by Binary Ninja as a plugin package (other tools may import this file on its own)
    try:
        from .pe_triage.plugin import register as _r
    except ModuleNotFoundError as _missing:
        # Only a missing Binary Ninja API (the folder imported outside Binary Ninja) is silent;
        # any other import failure is raised so that Binary Ninja logs why the plugin did not load.
        if _missing.name != "binaryninja":
            raise
    else:
        _r()
