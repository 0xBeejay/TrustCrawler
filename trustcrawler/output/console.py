"""Main output orchestrator - coordinates diagram, tables, and commands."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.text import Text

from trustcrawler.analyser.models import Severity, Trust
from trustcrawler.commands.generator import AttackCommands, generate_commands
from trustcrawler.output.diagram import render_trust_map
from trustcrawler.output.tables import (
    attack_paths_panel,
    command_block_panel,
    trust_detail_panel,
    trust_summary_table,
)


class TrustCrawlerOutput:
    """Orchestrates the full output flow: banner -> diagram -> tables -> commands."""

    def __init__(self, console: Console | None = None):
        self.console = console or Console()

    def print_banner(self, domain: str):
        """Print the TrustCrawler banner."""
        banner = Text()
        banner.append("TRUSTCRAWLER", style="bold red")
        banner.append(" v1.0", style="dim")
        banner.append(f"  |  Enumerating trusts for ", style="dim")
        banner.append(domain.upper(), style="bold yellow")

        self.console.print()
        self.console.print(Panel(banner, border_style="red", expand=True))
        self.console.print()

    def print_no_trusts(self, domain: str):
        """Print message when no trusts are found."""
        self.console.print(
            f"[yellow]No trust relationships found for {domain.upper()}.[/yellow]"
        )
        self.console.print(
            "[dim]This domain appears to be a standalone domain with no trusts.[/dim]"
        )

    def print_results(
        self,
        source_domain: str,
        trusts: list[Trust],
        toolset: str = "all",
        focus_trust: str | None = None,
        brief: bool = False,
    ):
        """Print the full analysis results.

        Args:
            source_domain: The domain we enumerated
            trusts: List of analysed Trust objects
            toolset: "linux", "windows", or "all"
            focus_trust: If set, only show this specific trust
            brief: If True, show compact output without full command blocks
        """
        if not trusts:
            self.print_no_trusts(source_domain)
            return

        display_trusts = trusts
        if focus_trust:
            display_trusts = [
                t for t in trusts
                if t.target_domain.upper() == focus_trust.upper()
            ]
            if not display_trusts:
                self.console.print(
                    f"[red]Trust to {focus_trust} not found.[/red]"
                )
                self.console.print("[dim]Available trusts:[/dim]")
                for t in trusts:
                    self.console.print(f"  - {t.target_domain}")
                return

        # 1. Trust Map Diagram
        self.console.print(render_trust_map(source_domain, trusts))
        self.console.print()

        # 2. Summary Table
        self.console.print(trust_summary_table(display_trusts))
        self.console.print()

        # 3. Detailed panels and commands for each trust
        for trust in display_trusts:
            self._print_trust_detail(trust, toolset, brief=brief)

    def _print_trust_detail(self, trust: Trust, toolset: str, brief: bool = False):
        """Print detailed analysis for a single trust."""
        # Trust detail panel
        self.console.print(trust_detail_panel(trust))

        # Attack paths panel
        paths_panel = attack_paths_panel(trust)
        if paths_panel:
            self.console.print(paths_panel)

        # Generate and print commands
        if trust.attack_paths:
            all_commands = generate_commands(trust, toolset=toolset)
            if brief:
                self._print_commands_brief(all_commands, toolset)
            else:
                self._print_commands(all_commands, toolset)

        self.console.print()

    def _print_commands(self, all_commands: list[AttackCommands], toolset: str):
        """Print command blocks for all attack paths."""
        for attack_cmds in all_commands:
            path = attack_cmds.attack_path
            if not path.commands_key:
                continue

            self.console.print(
                Rule(
                    f"Commands: {path.name} "
                    f"({attack_cmds.trust.source_domain} -> "
                    f"{attack_cmds.trust.target_domain})",
                    style=path.severity.color,
                )
            )

            if toolset in ("linux", "all") and attack_cmds.linux_commands:
                for block in attack_cmds.linux_commands:
                    self.console.print(command_block_panel(
                        attack_name=path.name,
                        trust=attack_cmds.trust,
                        tool_name=block.tool_name,
                        steps=block.steps,
                        platform="linux",
                    ))

            if toolset in ("windows", "all") and attack_cmds.windows_commands:
                for block in attack_cmds.windows_commands:
                    self.console.print(command_block_panel(
                        attack_name=path.name,
                        trust=attack_cmds.trust,
                        tool_name=block.tool_name,
                        steps=block.steps,
                        platform="windows",
                    ))

    def _print_commands_brief(self, all_commands: list[AttackCommands], toolset: str):
        """Print a compact command summary instead of full panels."""
        from rich.table import Table

        rows = []
        for attack_cmds in all_commands:
            path = attack_cmds.attack_path
            if not path.commands_key:
                continue

            tools = []
            if toolset in ("linux", "all"):
                tools.extend(b.tool_name for b in attack_cmds.linux_commands)
            if toolset in ("windows", "all"):
                tools.extend(b.tool_name for b in attack_cmds.windows_commands)

            if tools:
                rows.append((path, tools))

        if not rows:
            return

        table = Table(
            title="Available Commands",
            title_style="bold green",
            border_style="green",
            show_lines=False,
        )
        table.add_column("Attack Path", style="bold white")
        table.add_column("Severity", justify="center")
        table.add_column("Tools", style="green")

        for path, tools in rows:
            table.add_row(
                path.name,
                f"[{path.severity.color}]{path.severity.value}[/{path.severity.color}]",
                ", ".join(dict.fromkeys(tools)),
            )

        self.console.print(table)
        self.console.print(
            "[dim]  Run without --brief to see full command blocks.[/dim]"
        )

    def print_error(self, message: str):
        """Print an error message."""
        self.console.print(f"[bold red]Error:[/bold red] {message}")

    def print_info(self, message: str):
        """Print an info message."""
        self.console.print(f"[dim]{message}[/dim]")

    def print_section(self, title: str):
        """Print a section header."""
        self.console.print()
        self.console.print(Rule(title, style="cyan"))
        self.console.print()

    def print_collector_status(self, name: str, count: int):
        """Print status for a collector run."""
        if count > 0:
            self.console.print(
                f"  [green]+[/green] {name}: [bold]{count}[/bold] results"
            )
        else:
            self.console.print(
                f"  [dim]-[/dim] {name}: [dim]none found[/dim]"
            )
