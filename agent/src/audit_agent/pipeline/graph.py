"""LangGraph graph definition: nodes, edges, conditional loops, fan-out."""
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from audit_agent.pipeline.nodes import (
    PipelineDependencies,
    make_context_construction_node,
    make_discoverer_node,
    make_static_analysis_node,
)
from audit_agent.pipeline.state import AuditState


def route_after_static_analysis(state: AuditState) -> str:
    """Route to context construction or terminate early."""
    if state.get("terminated", False):
        return END
    return "context_construction"


def route_after_context_construction(state: AuditState) -> str:
    """Route to discoverer or terminate early."""
    if state.get("terminated", False):
        return END
    return "discoverer"


def build_audit_graph(deps: PipelineDependencies) -> CompiledStateGraph:
    """Construct and compile the minimal LangGraph audit pipeline.

    Nodes:
      - static_analysis: Slither static analysis
      - context_construction: Read source, extract context, budget
      - discoverer: LLM-based vulnerability discovery

    Edges:
      - START -> static_analysis
      - static_analysis -> context_construction (or END if terminated)
      - context_construction -> discoverer (or END if terminated)
      - discoverer -> END
    """
    builder = StateGraph(AuditState)

    builder.add_node("static_analysis", make_static_analysis_node(deps))
    builder.add_node("context_construction", make_context_construction_node(deps))
    builder.add_node("discoverer", make_discoverer_node(deps))

    builder.add_edge(START, "static_analysis")
    builder.add_conditional_edges(
        "static_analysis",
        route_after_static_analysis,
        {"context_construction": "context_construction", END: END},
    )
    builder.add_conditional_edges(
        "context_construction",
        route_after_context_construction,
        {"discoverer": "discoverer", END: END},
    )
    builder.add_edge("discoverer", END)

    return builder.compile()

