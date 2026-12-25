#pragma once
#include <aero/types.h>

namespace tpm {

void init(bool boot_tcg2_present);
void extend_pcr(u32 pcr_idx, const void *data, usize len);
bool is_present();
bool seal_secret(const u8 *secret, u32 secret_len, u8 *out_blob, u32 *out_blob_len);
bool unseal_secret(const u8 *blob, u32 blob_len, u8 *out_secret, u32 *out_secret_len);

} // namespace tpm
