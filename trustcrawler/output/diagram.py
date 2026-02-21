"""ASCII trust map renderer."""

from __future__ import annotations

from rich.panel import Panel
from rich.text import Text

from trustcrawler.analyser.models import Trust, TrustCategory, TrustDirection


def render_trust_map(source_domain: str, trusts: list[Trust]) -> Panel:
    """Render an ASCII trust map showing all relationships.

    Creates a visual diagram showing the source domain at center
    with all trust relationships branching out.
    """
    if not trusts:
        return Panel(
            "[dim]No trusts discovered.[/dim]",
            title="Trust Map",
            border_style="blue",
        )

    lines: list[str] = []

    # Group trusts by category
    intra_forest = [t for t in trusts if t.category in (
        TrustCategory.PARENT_CHILD, TrustCategory.TREE_ROOT
    )]
    forest_trusts = [t for t in trusts if t.category == TrustCategory.FOREST]
    external_trusts = [t for t in trusts if t.category == TrustCategory.EXTERNAL]
    other_trusts = [t for t in trusts if t.category in (
        TrustCategory.MIT_REALM, TrustCategory.PAM_TRUST, TrustCategory.UNKNOWN
    )]

    source = source_domain.upper()

    # Build the map
    lines.append("")

    # Find parent domains (domains we are a child of)
    parents = [t for t in intra_forest if _is_parent(source, t.target_domain)]
    children = [t for t in intra_forest if _is_child(source, t.target_domain)]
    siblings = [t for t in intra_forest if t not in parents and t not in children]

    # Render parent connections above
    for trust in parents:
        arrow = _get_arrow(trust)
        label = _get_label(trust)
        lines.append(
            f"   [bold white]{trust.target_domain}[/bold white]"
        )
        lines.append(
            f"       {arrow}  [dim]({label})[/dim]"
        )
        lines.append(f"       |")

    # Render source domain (center)
    lines.append(f"   [bold yellow on black] {source} [/bold yellow on black]")

    # Render child and other connections below
    all_below = children + siblings + forest_trusts + external_trusts + other_trusts

    if all_below:
        # Build lines for each trust
        for i, trust in enumerate(all_below):
            is_last = i == len(all_below) - 1
            connector = "└" if is_last else "├"
            pipe = " " if is_last else "│"

            arrow = _get_arrow(trust)
            label = _get_label(trust)
            domain = trust.target_domain

            # Color based on category
            color = _category_color(trust.category)

            lines.append(
                f"       {connector}── {arrow} ── "
                f"[{color}]{domain}[/{color}]"
                f"  [dim]({label})[/dim]"
            )

            # Show key info on second line
            details = _trust_quick_info(trust)
            if details:
                lines.append(
                    f"       {pipe}         [dim]{details}[/dim]"
                )

            # Show child domains discovered via recursive crawl
            if trust.child_domains_crawled:
                for j, child in enumerate(trust.child_domains_crawled):
                    child_last = j == len(trust.child_domains_crawled) - 1
                    child_conn = "└" if child_last else "├"
                    lines.append(
                        f"       {pipe}         {child_conn}── "
                        f"[dim cyan]{child}[/dim cyan]"
                        f"  [dim](child domain — crawled)[/dim]"
                    )

    lines.append("")

    content = "\n".join(lines)
    return Panel(
        content,
        title="[bold cyan]Trust Map[/bold cyan]",
        border_style="cyan",
        expand=True,
    )


def _is_parent(source: str, target: str) -> bool:
    """Check if target is a parent domain of source."""
    source = source.lower()
    target = target.lower()
    return source.endswith(f".{target}")


def _is_child(source: str, target: str) -> bool:
    """Check if target is a child domain of source."""
    source = source.lower()
    target = target.lower()
    return target.endswith(f".{source}")


def _get_arrow(trust: Trust) -> str:
    """Get a styled arrow for the trust direction."""
    arrows = {
        TrustDirection.DISABLED: "[dim]×××[/dim]",
        TrustDirection.INBOUND: "[cyan]◄──[/cyan]",
        TrustDirection.OUTBOUND: "[green]──►[/green]",
        TrustDirection.BIDIRECTIONAL: "[yellow]◄─►[/yellow]",
    }
    return arrows[trust.direction]


def _get_label(trust: Trust) -> str:
    """Get a short label for the trust type."""
    labels = {
        TrustCategory.PARENT_CHILD: "Parent-Child",
        TrustCategory.TREE_ROOT: "Tree-Root",
        TrustCategory.FOREST: "Forest",
        TrustCategory.EXTERNAL: "External",
        TrustCategory.MIT_REALM: "MIT Realm",
        TrustCategory.PAM_TRUST: "PAM/PIM",
        TrustCategory.UNKNOWN: "Unknown",
    }
    direction_label = trust.direction.label.lower()
    return f"{labels[trust.category]}, {direction_label}"


def _category_color(category: TrustCategory) -> str:
    """Get color for a trust category."""
    colors = {
        TrustCategory.PARENT_CHILD: "bold red",
        TrustCategory.TREE_ROOT: "bold red",
        TrustCategory.FOREST: "bold yellow",
        TrustCategory.EXTERNAL: "bold blue",
        TrustCategory.MIT_REALM: "dim",
        TrustCategory.PAM_TRUST: "bold magenta",
        TrustCategory.UNKNOWN: "dim",
    }
    return colors.get(category, "dim")


def _trust_quick_info(trust: Trust) -> str:
    """Get a quick info string for a trust in the diagram."""
    parts = []

    if trust.category in (TrustCategory.PARENT_CHILD, TrustCategory.TREE_ROOT):
        if not trust.sid_filtering_enabled:
            parts.append("[red]SID filtering OFF[/red]")
        else:
            parts.append("[yellow]SID filtering ON (quarantined)[/yellow]")
    else:
        if not trust.sid_filtering_enabled:
            parts.append("[red]SID filtering OFF![/red]")

    if trust.selective_auth_enabled:
        parts.append("[green]Selective auth[/green]")

    if not trust.tgt_delegation_allowed:
        parts.append("No TGT deleg")

    critical_paths = sum(
        1 for p in trust.attack_paths
        if p.severity.value == "CRITICAL"
    )
    if critical_paths:
        parts.append(f"[bold red]{critical_paths} CRITICAL paths[/bold red]")

    return " | ".join(parts)
