"""Rich table formatters for trust information display."""

from __future__ import annotations

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from trustcrawler.analyser.models import (
    AttackPath,
    Severity,
    Trust,
    TrustCategory,
    TrustDirection,
)


def trust_summary_table(trusts: list[Trust]) -> Table:
    """Create a summary table of all discovered trusts."""
    table = Table(
        title="Discovered Trusts",
        show_header=True,
        header_style="bold cyan",
        border_style="blue",
        show_lines=True,
    )

    table.add_column("Target Domain", style="bold white")
    table.add_column("NetBIOS", style="dim")
    table.add_column("Direction", justify="center")
    table.add_column("Category", style="bold")
    table.add_column("SID Filtering", justify="center")
    table.add_column("Selective Auth", justify="center")
    table.add_column("Transitive", justify="center")
    table.add_column("Paths", justify="center")

    for trust in trusts:
        direction_text = _direction_styled(trust.direction)
        category_text = _category_styled(trust.category)
        sid_filter_text = _bool_indicator(trust.sid_filtering_enabled, invert=True)
        selective_text = _bool_indicator(trust.selective_auth_enabled, invert=True)
        transitive_text = _bool_indicator(trust.is_transitive)

        critical_count = sum(
            1 for p in trust.attack_paths if p.severity == Severity.CRITICAL
        )
        high_count = sum(
            1 for p in trust.attack_paths if p.severity == Severity.HIGH
        )
        path_summary = ""
        if critical_count:
            path_summary += f"[red]{critical_count} CRIT[/red] "
        if high_count:
            path_summary += f"[yellow]{high_count} HIGH[/yellow]"
        if not path_summary:
            total = sum(
                1 for p in trust.attack_paths if p.severity != Severity.INFO
            )
            path_summary = f"[dim]{total}[/dim]" if total else "[dim]-[/dim]"

        table.add_row(
            trust.target_domain,
            trust.target_netbios,
            direction_text,
            category_text,
            sid_filter_text,
            selective_text,
            transitive_text,
            path_summary,
        )

    return table


def trust_detail_panel(trust: Trust) -> Panel:
    """Create a detailed panel for a single trust."""
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Property", style="bold cyan", width=18)
    table.add_column("Value")

    table.add_row("Type", trust.category.value)
    table.add_row("Direction", trust.direction.label)
    table.add_row("Trust Type", trust.trust_type.label)
    table.add_row("SID Filtering", _sid_filter_detail(trust))
    table.add_row("Selective Auth", _selective_auth_detail(trust))
    table.add_row("TGT Delegation", _tgt_delegation_detail(trust))
    table.add_row("Encryption", trust.encryption_label)
    table.add_row("Transitive", "Yes" if trust.is_transitive else "No")
    table.add_row("Trusted SID", trust.target_sid or "[dim]N/A[/dim]")
    table.add_row(
        "Attributes",
        f"0x{trust.trust_attributes:X} ({_flags_summary(trust)})",
    )

    # Child domains crawled
    if trust.child_domains_crawled:
        table.add_row(
            "Child Domains",
            "[cyan]"
            + ", ".join(trust.child_domains_crawled)
            + "[/cyan]  [dim](crawled for transitive findings)[/dim]",
        )

    # Foreign principals summary
    if trust.foreign_principals:
        # Build per-principal detail lines
        fp_details = []
        for fp in trust.foreign_principals[:8]:
            name = fp.resolved_name or f"RID {fp.sid.rsplit('-', 1)[-1]}"
            # Extract short group names from memberOf DNs
            groups = [_dn_to_short(g) for g in fp.member_of[:3]]
            group_str = ", ".join(groups) if groups else "unknown group"
            location = f" in {fp.found_in_domain}" if fp.found_in_domain else ""
            fp_details.append(
                f"[bold]{name}[/bold] -> {group_str}{location}"
            )

        if len(trust.foreign_principals) > 8:
            fp_details.append(
                f"[dim]... +{len(trust.foreign_principals) - 8} more[/dim]"
            )

        label = (
            f"[green]{len(trust.foreign_principals)} found[/green]\n"
            + "\n".join(f"  {d}" for d in fp_details)
        )
        table.add_row("Foreign Members", label)
    # ADCS templates
    if trust.cert_templates:
        names = ", ".join(t.name for t in trust.cert_templates[:5])
        if len(trust.cert_templates) > 5:
            names += f" (+{len(trust.cert_templates) - 5} more)"
        table.add_row(
            "Vuln Templates",
            f"[red]{len(trust.cert_templates)} found[/red]  [dim]{names}[/dim]",
        )
    # SPN targets
    if trust.spn_targets:
        spns = ", ".join(
            f"{s.samaccountname} ({s.spn})" for s in trust.spn_targets[:5]
        )
        if len(trust.spn_targets) > 5:
            spns += f" (+{len(trust.spn_targets) - 5} more)"
        table.add_row(
            "SPN Targets",
            f"[yellow]{len(trust.spn_targets)} found[/yellow]  [dim]{spns}[/dim]",
        )
    # Shared accounts (password reuse)
    if hasattr(trust, "shared_accounts") and trust.shared_accounts:
        accts = ", ".join(
            a.samaccountname for a in trust.shared_accounts[:5]
        )
        if len(trust.shared_accounts) > 5:
            accts += f" (+{len(trust.shared_accounts) - 5} more)"
        table.add_row(
            "Shared Accounts",
            f"[yellow]{len(trust.shared_accounts)} found[/yellow]  [dim]{accts}[/dim]",
        )

    title = f"Trust: {trust.source_domain} {trust.direction.arrow} {trust.target_domain}"
    return Panel(table, title=title, border_style="blue", expand=True)


def attack_paths_panel(trust: Trust) -> Panel | None:
    """Create a panel showing attack paths for a trust."""
    if not trust.attack_paths:
        return None

    lines: list[Text] = []
    for path in trust.attack_paths:
        severity_color = path.severity.color
        line = Text()
        line.append(f"  [{path.severity.value}] ", style=f"bold {severity_color}")
        line.append(path.name, style=f"bold {severity_color}")
        lines.append(line)

        desc_line = Text()
        desc_line.append(f"    {path.description}", style="dim")
        lines.append(desc_line)

        if path.prerequisites:
            for prereq in path.prerequisites:
                prereq_line = Text()
                prereq_line.append(f"    Requires: ", style="bold dim")
                prereq_line.append(prereq, style="dim")
                lines.append(prereq_line)

        if path.commands_key:
            cmd_line = Text()
            cmd_line.append("    -> Commands generated below", style="italic green")
            lines.append(cmd_line)

        lines.append(Text(""))

    content = Text("\n").join(lines)
    return Panel(
        content,
        title="Attack Paths",
        border_style="red",
        expand=True,
    )


def command_block_panel(
    attack_name: str,
    trust: Trust,
    tool_name: str,
    steps: list[dict],
    platform: str,
) -> Panel:
    """Create a panel for a command block."""
    lines = []
    for step in steps:
        step_num = step.get("step", "")
        title = step.get("title", "")
        command = step.get("command", "")
        prereq = step.get("prereq", "")
        notes = step.get("notes", [])

        if step_num:
            lines.append(f"[bold cyan]Step {step_num}:[/bold cyan] {title}")
        else:
            lines.append(f"[bold cyan]{title}[/bold cyan]")

        if prereq:
            lines.append(f"  [dim]Prereq: {prereq}[/dim]")

        lines.append("")
        for cmd_line in command.split("\n"):
            if cmd_line.strip().startswith("#"):
                lines.append(f"  [dim]{cmd_line}[/dim]")
            else:
                lines.append(f"  [bold green]{cmd_line}[/bold green]")
        lines.append("")

        for note in notes:
            lines.append(f"  [dim italic]Note: {note}[/dim italic]")

        lines.append("")

    content = "\n".join(lines)
    platform_icon = "Linux" if platform == "linux" else "Windows"
    panel_title = f"{attack_name} [{tool_name}] ({platform_icon})"
    return Panel(content, title=panel_title, border_style="green", expand=True)


def _direction_styled(direction: TrustDirection) -> str:
    """Style a trust direction for display."""
    colors = {
        TrustDirection.DISABLED: "dim",
        TrustDirection.INBOUND: "cyan",
        TrustDirection.OUTBOUND: "green",
        TrustDirection.BIDIRECTIONAL: "bold yellow",
    }
    return f"[{colors[direction]}]{direction.label}[/{colors[direction]}]"


def _category_styled(category: TrustCategory) -> str:
    """Style a trust category for display."""
    colors = {
        TrustCategory.PARENT_CHILD: "red",
        TrustCategory.TREE_ROOT: "red",
        TrustCategory.FOREST: "yellow",
        TrustCategory.EXTERNAL: "blue",
        TrustCategory.MIT_REALM: "dim",
        TrustCategory.PAM_TRUST: "magenta",
        TrustCategory.UNKNOWN: "dim",
    }
    color = colors.get(category, "dim")
    return f"[{color}]{category.value}[/{color}]"


def _bool_indicator(value: bool, invert: bool = False) -> str:
    """Create a styled boolean indicator. invert=True means True is bad."""
    if invert:
        if value:
            return "[red]Enabled[/red]"
        return "[green]Disabled[/green]"
    else:
        if value:
            return "[green]Yes[/green]"
        return "[dim]No[/dim]"


def _sid_filter_detail(trust: Trust) -> str:
    """Detailed SID filtering status string."""
    if trust.category in (TrustCategory.PARENT_CHILD, TrustCategory.TREE_ROOT):
        if trust.sid_filtering_enabled:
            return "[yellow]ENABLED (unusual for intra-forest!)[/yellow]"
        return "[red]DISABLED (default for intra-forest)[/red]"
    else:
        if trust.sid_filtering_enabled:
            return "[green]ENABLED (default)[/green]"
        return "[red]DISABLED (misconfiguration!)[/red]"


def _selective_auth_detail(trust: Trust) -> str:
    """Detailed selective auth status string."""
    if trust.selective_auth_enabled:
        return "[green]ENABLED (limits access)[/green]"
    return "[dim]Disabled (forest-wide auth)[/dim]"


def _tgt_delegation_detail(trust: Trust) -> str:
    """Detailed TGT delegation status string."""
    if trust.tgt_delegation_allowed:
        return "[yellow]Allowed[/yellow]"
    return "[green]Blocked (NO_TGT_DELEGATION)[/green]"


def _flags_summary(trust: Trust) -> str:
    """Human-readable summary of trust attribute flags."""
    from trustcrawler.analyser.models import TrustAttributeFlag

    flags = []
    for flag in TrustAttributeFlag:
        if trust.has_flag(flag):
            flags.append(flag.name)
    return ", ".join(flags) if flags else "NONE"


def _dn_to_short(dn: str) -> str:
    """Extract a short name from a Distinguished Name.

    CN=OpsAdmins,OU=Groups,DC=ops,DC=comply,DC=com -> OpsAdmins (ops.comply.com)
    """
    cn = ""
    domain_parts = []
    for component in dn.split(","):
        component = component.strip()
        if component.upper().startswith("CN=") and not cn:
            cn = component[3:]
        elif component.upper().startswith("DC="):
            domain_parts.append(component[3:])

    domain = ".".join(domain_parts) if domain_parts else ""
    if cn and domain:
        return f"{cn} ({domain})"
    return cn or dn
