"""Write the tier-3 MLP head as an ONNX model.

Uses only the protobuf schema that ships with the ``onnx`` package (``onnx_ml_pb2.py``), loaded
by path: the package's compiled extension is blocked by Application Control on the development
machine, and the schema is all an exporter needs. ONNX Runtime runs the result.

Graph: ``features [N, F] -> Gemm(W1, b1) -> Relu -> Gemm(W2, b2) -> Sigmoid -> prob [N, 1]``.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import numpy as np

OPSET = 13
IR_VERSION = 8


def _schema() -> ModuleType:
    spec = importlib.util.find_spec("onnx")
    if spec is None or not spec.submodule_search_locations:
        raise RuntimeError("the onnx package is needed to export (uv sync --group training)")
    path = Path(next(iter(spec.submodule_search_locations))) / "onnx_ml_pb2.py"
    mod_spec = importlib.util.spec_from_file_location("_mcpfw_onnx_ml_pb2", path)
    if mod_spec is None or mod_spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(mod)
    return mod


def mlp_model(
    w1: np.ndarray[Any, Any],
    b1: np.ndarray[Any, Any],
    w2: np.ndarray[Any, Any],
    b2: np.ndarray[Any, Any],
) -> bytes:
    """Serialized ONNX model for ``sigmoid(relu(x @ w1 + b1) @ w2 + b2)``."""
    pb: Any = _schema()
    n_in, hidden = w1.shape
    if b1.shape != (hidden,) or w2.shape != (hidden, 1) or b2.shape != (1,):
        raise ValueError("inconsistent MLP shapes")

    def tensor(name: str, arr: np.ndarray[Any, Any]) -> Any:
        t = pb.TensorProto(name=name, data_type=pb.TensorProto.FLOAT, dims=list(arr.shape))
        t.raw_data = np.ascontiguousarray(arr, dtype="<f4").tobytes()
        return t

    def value(name: str, dims: list[int | str]) -> Any:
        v = pb.ValueInfoProto(name=name)
        v.type.tensor_type.elem_type = pb.TensorProto.FLOAT
        for d in dims:
            dim = v.type.tensor_type.shape.dim.add()
            if isinstance(d, str):
                dim.dim_param = d
            else:
                dim.dim_value = d
        return v

    graph = pb.GraphProto(name="mcpfw_tier3_head")
    graph.initializer.extend(
        [tensor("W1", w1), tensor("B1", b1), tensor("W2", w2), tensor("B2", b2)]
    )
    graph.input.append(value("features", ["N", int(n_in)]))
    graph.output.append(value("prob", ["N", 1]))
    graph.node.extend(
        [
            pb.NodeProto(
                op_type="Gemm", input=["features", "W1", "B1"], output=["h"], name="gemm1"
            ),
            pb.NodeProto(op_type="Relu", input=["h"], output=["r"], name="relu"),
            pb.NodeProto(op_type="Gemm", input=["r", "W2", "B2"], output=["z"], name="gemm2"),
            pb.NodeProto(op_type="Sigmoid", input=["z"], output=["prob"], name="sigmoid"),
        ]
    )
    model = pb.ModelProto(ir_version=IR_VERSION, producer_name="mcp-firewall", graph=graph)
    model.opset_import.append(pb.OperatorSetIdProto(domain="", version=OPSET))
    data: bytes = model.SerializeToString()
    return data
