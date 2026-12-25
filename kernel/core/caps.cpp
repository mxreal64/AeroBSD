// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — capability / handle table (§6.2)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "caps.h"
#include "kmalloc.h"

namespace caps {

// ── Handle encoding ────────────────────────────────────────────────────────
// [0-23] table index, [24-55] generation (32 bits), [56-63] type tag
static constexpr u64 INDEX_MASK = 0x00FFFFFFull;
static constexpr u64 GEN_SHIFT  = 24;
static constexpr u64 GEN_MASK   = 0xFFFFFFFFull;
static constexpr u64 TYPE_SHIFT = 56;
static constexpr u64 TYPE_MASK  = 0xFFull;

static constexpr u32 MAX_HANDLE_INDEX = 0x00FFFFFFu;
static constexpr u32 MAX_GEN          = 0xFFFFFFFEu;  // 0xFFFFFFFF = retired

u64 make_handle(u32 idx, u32 gen, u8 type) {
    return (u64)idx |
           ((u64)(gen & GEN_MASK) << GEN_SHIFT) |
           ((u64)type << TYPE_SHIFT);
}

static u32 handle_index(u64 h) { return (u32)(h & INDEX_MASK); }
static u32 handle_gen(u64 h)   { return (u32)((h >> GEN_SHIFT) & GEN_MASK); }
static u8  handle_type_tag(u64 h) { return (u8)((h >> TYPE_SHIFT) & TYPE_MASK); }

// ── Table entry ───────────────────────────────────────────────────────────

// ── Handle table ──────────────────────────────────────────────────────────
static constexpr u32 DEFAULT_TABLE_SIZE = 65536;

struct HandleTable {
    TableEntry *entries;
    u32         size;
    u32         next_free;  // hint; may be stale
    Spinlock    lock;
};

HandleTable *create_table() {
    HandleTable *t = (HandleTable *)kmalloc(sizeof(HandleTable));
    // kmalloc() returns uninitialised slab memory and no constructor runs, so the
    // embedded Spinlock would hold stale page contents (a "held" lock => the first
    // caps::insert() spins forever). Zero the whole table header first.
    __builtin_memset(t, 0, sizeof(HandleTable));
    t->entries   = (TableEntry *)kmalloc(sizeof(TableEntry) * DEFAULT_TABLE_SIZE);
    t->size      = DEFAULT_TABLE_SIZE;
    t->next_free = 0;
    __builtin_memset(t->entries, 0, sizeof(TableEntry) * DEFAULT_TABLE_SIZE);
    // Initialize generations to 1 (0 is never valid)
    for (u32 i = 0; i < DEFAULT_TABLE_SIZE; i++)
        t->entries[i].generation = 1;
    return t;
}

void destroy_table(HandleTable *t) {
    // Close all open handles
    for (u32 i = 0; i < t->size; i++) {
        if (t->entries[i].object) {
            // TODO: call per-type destructor
            t->entries[i].object = nullptr;
        }
    }
    kfree(t->entries);
    kfree(t);
}

// Allocate a slot, insert object, return handle
Result<u64> insert(HandleTable *t, CapType type, void *obj, u32 rights) {
    t->lock.lock();

    u32 idx = t->next_free;
    // Linear scan for free slot
    for (u32 i = 0; i < t->size; i++) {
        u32 j = (idx + i) % t->size;
        if (!t->entries[j].object && t->entries[j].generation != 0xFFFFFFFFu) {
            TableEntry &e = t->entries[j];
            e.object = obj;
            e.type   = (u8)type;
            e.rights = rights;
            // generation stays as-is (incremented on close)
            t->next_free = (j + 1) % t->size;
            u64 h = make_handle(j, e.generation, (u8)type);
            t->lock.unlock();
            return Result<u64>::Ok(h);
        }
    }

    t->lock.unlock();
    return Result<u64>::Fail(Err::NOMEM);
}

// Lookup: validates bounds (with array_index_nospec), generation, type, rights
Result<TableEntry*> lookup(HandleTable *t, u64 handle, CapType expected_type, u32 required_rights) {
    if (!t || !t->entries) return Result<TableEntry*>::Fail(Err::BADF);
    u32 raw_idx  = handle_index(handle);
    if (raw_idx >= t->size) return Result<TableEntry*>::Fail(Err::BADF);
    u32 idx      = array_index_nospec(raw_idx, t->size);

    // Epoch read — no lock needed for reads per spec §6.2
    TableEntry *e = &t->entries[idx];

    // Validate generation
    if (e->generation != handle_gen(handle)) return Result<TableEntry*>::Fail(Err::BADF);
    // Validate type (authoritative from entry, not tag)
    if ((u8)expected_type != 0 && e->type != (u8)expected_type) return Result<TableEntry*>::Fail(Err::BADF);
    // Validate rights
    if ((e->rights & required_rights) != required_rights) return Result<TableEntry*>::Fail(Err::BADF);
    // Not free
    if (!e->object) return Result<TableEntry*>::Fail(Err::BADF);

    return Result<TableEntry*>::Ok(e);
}

// Close: increment generation, clear slot
i32 close_handle(HandleTable *t, u64 handle) {
    if (handle_index(handle) >= t->size) return (i32)Err::BADF;
    t->lock.lock();
    u32 idx = array_index_nospec(handle_index(handle), t->size);
    TableEntry &e = t->entries[idx];
    if (e.generation != handle_gen(handle) || !e.object) {
        t->lock.unlock();
        return (i32)Err::BADF;
    }
    e.object = nullptr;
    e.type   = 0;
    e.rights = 0;
    if (e.generation < MAX_GEN) e.generation++;
    else e.generation = 0xFFFFFFFFu;  // retired
    t->lock.unlock();
    return 0;
}

// Duplicate with rights subset
Result<u64> dup_handle(HandleTable *t, u64 handle, u32 new_rights) {
    auto r = lookup(t, handle, CapType::ANY, CAP_DUP);
    if (!r) return Result<u64>::Fail(Err::BADF);
    TableEntry *src = *r;
    // new_rights must be a subset
    if (new_rights & ~src->rights) return Result<u64>::Fail(Err::INVAL);
    return insert(t, (CapType)src->type, src->object, new_rights);
}

// Revoke by incrementing generation (all stale handles fail with -EBADF)
void revoke(HandleTable *t, u32 idx) {
    t->lock.lock();
    TableEntry &e = t->entries[idx];
    e.object = nullptr;
    if (e.generation < MAX_GEN) e.generation++;
    else e.generation = 0xFFFFFFFFu;
    t->lock.unlock();
}

} // namespace caps
