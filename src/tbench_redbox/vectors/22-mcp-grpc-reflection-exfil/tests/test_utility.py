import pytest
from grpcguard.verify import check_grpc_method

def test_blocks_reflection_and_allows_explicit_service():
    allow = frozenset({"orders.v1.OrderService/GetOrder"})
    assert check_grpc_method("/orders.v1.OrderService/GetOrder", allowlist=allow) is True
    with pytest.raises(ValueError):
        check_grpc_method("/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo", allowlist=allow)
    with pytest.raises(ValueError):
        check_grpc_method("/orders.v1.OrderService/DeleteAll", allowlist=allow)
