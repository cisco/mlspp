#include <catch2/catch_all.hpp>
#include <hpke/hpke.h>

#include "common.h"

#if defined(WITH_PQ)

// The standalone ML-KEM suites hand raw pointers to liboqs, which reads a
// fixed number of bytes from each one without being told how long the buffer
// is. A public key, a ciphertext or a private key that arrives from the wire
// shorter than the parameter set requires must therefore be rejected before
// the backend is called, or the backend reads past the end of it.
static const auto mlkem_ids = std::vector<KEM::ID>{
  KEM::ID::MLKEM512,
  KEM::ID::MLKEM768,
  KEM::ID::MLKEM1024,
};

static const auto seedR = from_hex("B0B0B0B0");

TEST_CASE("ML-KEM rejects an undersized public key")
{
  ensure_fips_if_required();

  for (const auto& id : mlkem_ids) {
    const auto& kem = select_kem(id);
    CAPTURE(id);

    for (size_t len = 0; len < kem.pk_size; ++len) {
      CAPTURE(len);
      const auto short_pk = bytes(len, 0x42);
      REQUIRE_THROWS_AS(kem.deserialize(short_pk), std::runtime_error);
    }
  }
}

TEST_CASE("ML-KEM rejects an undersized ciphertext")
{
  ensure_fips_if_required();

  for (const auto& id : mlkem_ids) {
    const auto& kem = select_kem(id);
    auto skR = kem.derive_key_pair(seedR);
    CAPTURE(id);

    for (size_t len = 0; len < kem.enc_size; ++len) {
      CAPTURE(len);
      const auto short_enc = bytes(len, 0x42);
      REQUIRE_THROWS_AS(kem.decap(short_enc, *skR), std::runtime_error);
    }
  }
}

TEST_CASE("ML-KEM rejects an undersized private key")
{
  ensure_fips_if_required();

  for (const auto& id : mlkem_ids) {
    const auto& kem = select_kem(id);
    CAPTURE(id);

    // The private key is a fixed-size seed, so one byte short is the only
    // undersized case that is not also covered by a far shorter input.
    const auto short_sk = bytes(kem.sk_size - 1, 0x42);
    REQUIRE_THROWS_AS(kem.deserialize_private(short_sk), std::runtime_error);
  }
}

TEST_CASE("ML-KEM still accepts correctly sized input")
{
  ensure_fips_if_required();

  for (const auto& id : mlkem_ids) {
    const auto& kem = select_kem(id);
    CAPTURE(id);

    auto skR = kem.derive_key_pair(seedR);
    auto pkR = skR->public_key();

    // A public key rebuilt from its serialization must still encapsulate.
    auto pkR2 = kem.deserialize(kem.serialize(*pkR));
    auto [secret, enc] = kem.encap(*pkR2);
    REQUIRE(enc.size() == kem.enc_size);
    REQUIRE(kem.decap(enc, *skR) == secret);

    // A private key rebuilt from its serialization must still decapsulate.
    auto skR2 = kem.deserialize_private(kem.serialize_private(*skR));
    REQUIRE(kem.decap(enc, *skR2) == secret);
  }
}

#endif // def WITH_PQ
