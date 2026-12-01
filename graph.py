"""StateGraph construction and edge connection."""

from __future__ import annotations

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from nodes import (
    ai_reverser_agent,
    ai_supervisor_agent,
    container_node,
    db_writer_node,
    deep_inspection_node,
    entry_node,
    ioc_extractor_node,
    script_analysis_node,
    static_feature_node,
    unpack_dotnet_node,
    unpack_native_node,
    unpack_python_node,
)
from state import AgentState

# route_flag -> target node
ROUTES: dict[str, str] = {
    "fast_track": "ai_supervisor_agent",
    "python": "unpack_python_node",
    "dotnet": "unpack_dotnet_node",
    "native": "unpack_native_node",
    "script": "script_analysis_node",
}


def route_after_entry(state: AgentState) -> str:
    """Conditional routing after entry_node. Defaults to 'native' for an unknown/empty flag."""
    return state.route_flag if state.route_flag in ROUTES else "native"


def build_graph() -> CompiledStateGraph:
    graph = StateGraph(AgentState)

    # Nodes
    graph.add_node("entry_node", entry_node)
    graph.add_node("unpack_python_node", unpack_python_node)
    graph.add_node("unpack_dotnet_node", unpack_dotnet_node)
    graph.add_node("unpack_native_node", unpack_native_node)
    graph.add_node("static_feature_node", static_feature_node)
    graph.add_node("deep_inspection_node", deep_inspection_node)
    graph.add_node("container_node", container_node)
    graph.add_node("script_analysis_node", script_analysis_node)
    graph.add_node("ioc_extractor_node", ioc_extractor_node)
    graph.add_node("ai_reverser_agent", ai_reverser_agent)
    graph.add_node("ai_supervisor_agent", ai_supervisor_agent)
    graph.add_node("db_writer_node", db_writer_node)

    # Edges
    graph.add_edge(START, "entry_node")
    graph.add_conditional_edges("entry_node", route_after_entry, ROUTES)

    for unpack in ("unpack_python_node", "unpack_dotnet_node", "unpack_native_node"):
        graph.add_edge(unpack, "static_feature_node")

    graph.add_edge("static_feature_node", "deep_inspection_node")
    # Installer/archive members are analyzed after the sample's own deep inspection,
    # before IoC extraction, so all evidence lands in the same state.
    graph.add_edge("deep_inspection_node", "container_node")
    graph.add_edge("container_node", "ioc_extractor_node")
    # Script samples skip the binary tools (capa/FLOSS/pefile/Ghidra) entirely.
    graph.add_edge("script_analysis_node", "ioc_extractor_node")
    graph.add_edge("ioc_extractor_node", "ai_reverser_agent")
    graph.add_edge("ai_reverser_agent", "ai_supervisor_agent")
    # fast_track also goes to ai_supervisor_agent, so it reaches db_writer_node the same way
    graph.add_edge("ai_supervisor_agent", "db_writer_node")
    graph.add_edge("db_writer_node", END)

    return graph.compile()
