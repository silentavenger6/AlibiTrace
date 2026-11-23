"""Small explicit adapter registry; no plugins or evidence-driven imports."""
from dataclasses import dataclass


@dataclass
class Discovery:
    files: list
    databases: list
    roots: list


def adapters(selection):
    from . import generic, hermes, lmstudio, ollama, openclaw
    # generic stays last: it reads only what the dedicated parsers did not claim
    registry = {"hermes": hermes, "ollama": ollama, "openclaw": openclaw, "lmstudio": lmstudio, "generic": generic}
    if selection == "all":
        return list(registry.items())
    if selection not in registry:
        raise ValueError(f"unknown application {selection!r}")
    return [(selection, registry[selection])]


def discover(name, module, ctx, claimed=()):
    if name == "generic":
        ctx.claimed_roots = sorted(set(ctx.claimed_roots) | set(claimed))
        return module.discover(ctx)
    if name == "hermes":
        roots = module.discover_homes(ctx)
        return Discovery(sorted({p for root in roots for p in ctx.source.walk(root)}),
                         [root + "/state.db" for root in roots], roots)
    return module.discover(ctx)
