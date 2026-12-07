"""One module per agent. Each defines ADAPTERS, a list of objects with key, name, tested, detect(ctx), inspect(ctx).

inspect() returns a core.Result. For state CHANGE it carries FileEdits with the full new file content; it never
writes anything itself. Raise core.ConfigError when a file cannot be rewritten safely (the agent becomes MANUAL and
manual_hint(ctx) tells the user what to set).
"""
