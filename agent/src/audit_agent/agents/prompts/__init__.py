"""Prompt templates and resource loading.

Naming contract (deliberately flat, no per-agent subdirectories):
    {category}.{version}.md   discoverer prompts, e.g. reentrancy.v1.md
    {agent}.{version}.md      judge.v1.md, verifier.v1.md
A new prompt revision is a NEW FILE: v1 stays on disk untouched, so any report can name the
exact prompt that produced its findings. Category ids come from knowledge/taxonomy.yaml.
"""
import importlib.resources


def load_prompt(name: str) -> str:
    """Load a prompt markdown file by name (e.g. 'reentrancy.v1'); '.md' is optional."""
    filename = name if name.endswith(".md") else f"{name}.md"
    try:
        ref = importlib.resources.files("audit_agent.agents.prompts") / filename
        if not ref.is_file():
            raise FileNotFoundError(f"prompt file not found: {filename}")
        return ref.read_text(encoding="utf-8")
    except (TypeError, ModuleNotFoundError) as err:
        raise FileNotFoundError(f"cannot access prompts package: {err}") from err
