// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — IOMMU (VT-d) init (§2.6)
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>

namespace iommu {

// Called once during boot after ACPI is parsed.
// Finds the DMAR table, sets up root/context tables, enables queued
// invalidation and interrupt remapping, then DMA translation.
// Returns true if the IOMMU is active, false if no DMAR or init failed
// (logs the reason; Tier 2 binding is refused without it).
bool init();

bool active();   // true if DMA translation + interrupt remapping are on

// ── Per-domain API (used by Tier 2 driver binding, §2.5) ─────────────────
struct Domain;
Domain *domain_create();
void    domain_destroy(Domain *d);
// Map [iova, iova+size) → phys. size must be page-aligned.
bool    domain_map(Domain *d, u64 iova, paddr_t pa, u64 size, bool writable);
void    domain_unmap(Domain *d, u64 iova, u64 size);
void    domain_flush_iotlb(Domain *d);

// Assign a PCI device (bus/dev/fn) to a domain.
// If domain == nullptr, moves the device to the global blocking domain.
bool    device_assign(u8 bus, u8 dev, u8 fn, Domain *domain);

} // namespace iommu
