"""Shared between the profiler (worker/aggregate.py, to flag identity_profile.privileged)
and the Entra Graph role adapter (worker/adapters/entra_graph.py, to decide which
directory roles are worth a Graph call to list members of). Lives in common/ rather
than in the adapter module so the vendor-agnostic aggregator doesn't import from a
vendor-specific adapter just to get a constant."""

PRIVILEGED_ROLE_NAMES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator",
    "User Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
}
