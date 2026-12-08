import pluggy
from ghostcred import plugin_specs

pm = pluggy.PluginManager("ghostcred")
pm.add_hookspecs(plugin_specs)

_plugins_loaded = False

def load_plugins():
    global _plugins_loaded
    if _plugins_loaded:
        return

    # Load default internal implementations
    from ghostcred.scanners import patterns
    from ghostcred.revocation import default_plugins
    for module in (patterns, default_plugins):
        if not pm.is_registered(module):
            pm.register(module)

    # Automatically load any plugins registered via setuptools entry points
    pm.load_setuptools_entrypoints("ghostcred")
    # Set last: a failure above must not leave later calls silently returning no patterns.
    _plugins_loaded = True
