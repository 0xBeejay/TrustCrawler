"""Command generation dispatcher - selects the right commands per attack path."""

from __future__ import annotations

from dataclasses import dataclass, field

from trustcrawler.analyser.models import AttackPath, Trust
from trustcrawler.commands.impacket_cmds import IMPACKET_COMMANDS
from trustcrawler.commands.mimikatz_cmds import MIMIKATZ_COMMANDS
from trustcrawler.commands.other_cmds import OTHER_COMMANDS
from trustcrawler.commands.rubeus_cmds import RUBEUS_COMMANDS


@dataclass
class CommandBlock:
    """A block of commands for a specific tool."""
    tool_name: str
    steps: list[dict] = field(default_factory=list)


@dataclass
class AttackCommands:
    """All command variants for an attack path."""
    attack_path: AttackPath
    trust: Trust
    linux_commands: list[CommandBlock] = field(default_factory=list)
    windows_commands: list[CommandBlock] = field(default_factory=list)


def generate_commands(
    trust: Trust,
    toolset: str = "all",
) -> list[AttackCommands]:
    """Generate commands for all attack paths on a trust.

    Args:
        trust: Trust with attack_paths populated
        toolset: "linux", "windows", or "all"

    Returns:
        List of AttackCommands, one per attack path
    """
    results = []

    for path in trust.attack_paths:
        if not path.commands_key:
            # Info-only paths with no actionable commands
            results.append(AttackCommands(
                attack_path=path,
                trust=trust,
            ))
            continue

        cmds = AttackCommands(
            attack_path=path,
            trust=trust,
        )

        key = path.commands_key

        if toolset in ("linux", "all"):
            cmds.linux_commands = _get_linux_commands(key, trust)

        if toolset in ("windows", "all"):
            cmds.windows_commands = _get_windows_commands(key, trust)

        results.append(cmds)

    return results


def _get_linux_commands(key: str, trust: Trust) -> list[CommandBlock]:
    """Get Linux toolset commands for a given key."""
    blocks = []

    # Impacket commands
    if key in IMPACKET_COMMANDS:
        steps = IMPACKET_COMMANDS[key](trust)
        blocks.append(CommandBlock(tool_name="Impacket", steps=steps))

    # Other Linux tools (certipy, netexec, pywerview)
    other_key_map = {
        "foreign_membership": "foreign_membership_netexec",
        "cross_adcs": "cross_adcs_certipy",
    }
    other_key = other_key_map.get(key, key)
    if other_key in OTHER_COMMANDS:
        steps = OTHER_COMMANDS[other_key](trust)
        blocks.append(CommandBlock(
            tool_name=_tool_name_from_key(other_key),
            steps=steps,
        ))

    return blocks


def _get_windows_commands(key: str, trust: Trust) -> list[CommandBlock]:
    """Get Windows toolset commands for a given key."""
    blocks = []

    # Rubeus commands
    if key in RUBEUS_COMMANDS:
        steps = RUBEUS_COMMANDS[key](trust)
        blocks.append(CommandBlock(tool_name="Rubeus", steps=steps))

    # Mimikatz commands
    if key in MIMIKATZ_COMMANDS:
        steps = MIMIKATZ_COMMANDS[key](trust)
        blocks.append(CommandBlock(tool_name="Mimikatz", steps=steps))

    # Other Windows tools (PowerView, Certify)
    other_key_map = {
        "foreign_membership": "foreign_membership_powerview",
        "cross_adcs": "cross_adcs_certify",
        "selective_auth_enum": "selective_auth_enum",
        "shadow_principals": "shadow_principals",
    }
    other_key = other_key_map.get(key, key)
    if other_key in OTHER_COMMANDS:
        steps = OTHER_COMMANDS[other_key](trust)
        blocks.append(CommandBlock(
            tool_name=_tool_name_from_key(other_key),
            steps=steps,
        ))

    return blocks


def _tool_name_from_key(key: str) -> str:
    """Derive a display tool name from an OTHER_COMMANDS key."""
    name_map = {
        "foreign_membership_powerview": "PowerView",
        "foreign_membership_netexec": "NetExec",
        "cross_adcs_certipy": "Certipy",
        "cross_adcs_certify": "Certify",
        "selective_auth_enum": "PowerView / LDAP",
        "shadow_principals": "PowerView / ADModule",
    }
    return name_map.get(key, key)
