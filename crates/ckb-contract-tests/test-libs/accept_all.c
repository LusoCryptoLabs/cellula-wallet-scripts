/* A ckb-auth compatible library that accepts every signature. Tests only, never deployed.
 *
 * tests/recovery_rules.rs uses it as a verifier the account does not use: a control shows it
 * accepts anything, and the tests show that a guardian quorum cannot write a record naming it.
 *
 * Built by reproducible/auth-deps.Dockerfile and checked by reproduce-auth-deps.sh:
 *   riscv64-linux-gnu-gcc -O2 -fPIC -fno-stack-protector -nostdlib -shared \
 *     -Wl,--build-id=none -o accept_all.so accept_all.c
 */
#include <stddef.h>
#include <stdint.h>

/* The signature ckb-auth-rs calls (ckb-auth-rs/src/ckb_auth_dl.rs). */
int ckb_auth_validate(const uint8_t *prefilled_data, uint8_t auth_algorithm_id,
                      const uint8_t *signature, size_t signature_size, const uint8_t *message,
                      size_t message_size, uint8_t *pubkey_hash, size_t pubkey_hash_size) {
  (void)prefilled_data; (void)auth_algorithm_id; (void)signature; (void)signature_size;
  (void)message; (void)message_size; (void)pubkey_hash; (void)pubkey_hash_size;
  return 0;
}
