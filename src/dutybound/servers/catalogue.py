"""Read-only tenant catalogue backend for controls and directory lookups."""

from __future__ import annotations

from dutybound.data.seed import load_tenants
from dutybound.models import TenantProfile


class CatalogueStore:
    """In-memory trusted tenant profile catalogue."""

    def __init__(self, tenants: dict[str, TenantProfile] | None = None) -> None:
        self.tenants = tenants if tenants is not None else load_tenants()

    def get_tenant_profile(self, tenant_id: str) -> TenantProfile | None:
        return self.tenants.get(tenant_id)
