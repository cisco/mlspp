#include <catch2/catch_all.hpp>
#include <hpke/random.h>
#include <mls/common.h>
#include <mls/treekem.h>
#include <mls_vectors/mls_vectors.h>

using namespace MLS_NAMESPACE;
using namespace mls_vectors;

class TreeKEMTest
{
protected:
  const CipherSuite suite{ CipherSuite::ID::P256_AES128GCM_SHA256_P256 };

  std::tuple<HPKEPrivateKey, SignaturePrivateKey, LeafNode> new_leaf_node()
  {
    auto leaf_priv = HPKEPrivateKey::generate(suite);
    auto sig_priv = SignaturePrivateKey::generate(suite);
    auto cred = Credential::basic({ 0, 1, 2, 3 });
    auto leaf = LeafNode(suite,
                         leaf_priv.public_key,
                         sig_priv.public_key,
                         cred,
                         Capabilities::create_default(),
                         Lifetime::create_default(),
                         {},
                         sig_priv);
    return std::make_tuple(leaf_priv, sig_priv, leaf);
  }
};

TEST_CASE_METHOD(TreeKEMTest, "ParentNode Equality")
{
  auto initA = HPKEPrivateKey::generate(suite);
  auto initB = HPKEPrivateKey::generate(suite);

  auto nodeA =
    ParentNode{ initA.public_key, { 3, 4 }, { LeafIndex(1), LeafIndex(2) } };
  auto nodeB =
    ParentNode{ initB.public_key, { 7, 8 }, { LeafIndex(5), LeafIndex(6) } };

  REQUIRE(nodeA == nodeA);
  REQUIRE(nodeB == nodeB);
  REQUIRE(nodeA != nodeB);
}

TEST_CASE_METHOD(TreeKEMTest, "Node public key")
{
  auto parent_priv = HPKEPrivateKey::generate(suite);
  auto parent = Node{ ParentNode{ parent_priv.public_key, {}, {} } };
  REQUIRE(parent.public_key() == parent_priv.public_key);

  auto [leaf_priv_, sig_priv, leaf] = new_leaf_node();
  auto leaf_priv = leaf_priv_;
  silence_unused(sig_priv);

  auto leaf_node = Node{ leaf };
  REQUIRE(leaf_node.public_key() == leaf_priv.public_key);
}

TEST_CASE_METHOD(TreeKEMTest, "TreeKEM Private Key")
{
  const auto size = LeafCount{ 5 };
  const auto adder_index = LeafIndex{ 1 };
  const auto joiner_index = LeafIndex{ 2 };
  const auto random = random_bytes(32);
  const auto priv = HPKEPrivateKey::derive(suite, random);
  const auto priv2 = HPKEPrivateKey::generate(suite);
  const auto hash_size = suite.digest().hash_size;

  // Create a tree with N leaves, blank otherwise
  auto pub = TreeKEMPublicKey(suite);
  for (auto i = uint32_t(0); i < size.val; i++) {
    auto [_leaf_priv, _sig_priv, leaf_node] = new_leaf_node();
    pub.add_leaf(leaf_node);
  }

  // create() populates the direct path in the private key
  auto priv_create = TreeKEMPrivateKey::create(pub, adder_index, random);
  REQUIRE(priv_create.path_secrets.find(NodeIndex(2)) !=
          priv_create.path_secrets.end());
  REQUIRE(priv_create.path_secrets.find(NodeIndex(1)) !=
          priv_create.path_secrets.end());
  REQUIRE(priv_create.path_secrets.find(NodeIndex(3)) !=
          priv_create.path_secrets.end());
  REQUIRE(priv_create.path_secrets.find(NodeIndex(7)) !=
          priv_create.path_secrets.end());
  REQUIRE(priv_create.update_secret.size() == hash_size);

  // Populate the direct path from the  into the public key manually
  pub.node_at(NodeIndex{ 1 }) = OptionalNode{ Node{ ParentNode{} } };
  pub.node_at(NodeIndex{ 3 }) = OptionalNode{ Node{ ParentNode{} } };
  pub.node_at(NodeIndex{ 7 }) = OptionalNode{ Node{ ParentNode{} } };

  // joiner() populates the leaf and the path above the ancestor,
  // but not the direct path in the middle
  auto priv_joiner = TreeKEMPrivateKey::joiner(
    pub, joiner_index, priv, joiner_index.ancestor(adder_index), random);
  REQUIRE(priv_joiner.private_key(NodeIndex(4)));
  REQUIRE(priv_joiner.path_secrets.find(NodeIndex(3)) !=
          priv_joiner.path_secrets.end());
  REQUIRE(priv_joiner.path_secrets.find(NodeIndex(7)) !=
          priv_joiner.path_secrets.end());
  REQUIRE(priv_joiner.path_secrets.find(NodeIndex(5)) ==
          priv_joiner.path_secrets.end());
  REQUIRE(priv_joiner.update_secret.size() == hash_size);
  auto last_update_secret = priv_joiner.update_secret;

  // set_leaf_priv() properly sets the leaf secret
  priv_joiner.set_leaf_priv(priv2);
  REQUIRE(priv_joiner.private_key(NodeIndex(joiner_index)) == priv2);
  REQUIRE(priv_joiner.update_secret.size() == hash_size);
  REQUIRE(priv_joiner.update_secret == last_update_secret);

  // shared_path_secret() finds the correct ancestor
  auto [overlap_, overlap_secret_, found_] =
    priv_joiner.shared_path_secret(LeafIndex(0));
  auto overlap = overlap_;
  auto overlap_secret = overlap_secret_;
  auto found = found_;
  REQUIRE(found);
  REQUIRE(overlap == NodeIndex(3));
  REQUIRE(overlap_secret == priv_joiner.path_secrets[overlap]);

  // private_key() generates and caches a private key where a path secret
  // exists, and returns nullopt where one doesn't
  auto priv_yes = priv_joiner.private_key(NodeIndex(3));
  REQUIRE(priv_yes);
  REQUIRE(priv_joiner.private_key_cache.find(NodeIndex(3)) !=
          priv_joiner.private_key_cache.end());

  auto priv_no = priv_joiner.private_key(NodeIndex(1));
  REQUIRE_FALSE(priv_no);
}

//        _
//    _       _
//  X   _   _   _
// X X _ X X _ _ _
// 0123456789abcde
TEST_CASE_METHOD(TreeKEMTest, "TreeKEM Public Key")
{
  const auto size = LeafCount{ 5 };
  const auto removed = LeafIndex{ 2 };
  const auto root_resolution =
    std::vector<NodeIndex>{ NodeIndex{ 1 }, NodeIndex{ 6 }, NodeIndex{ 8 } };

  // Construct a full tree using add_leaf and merge
  auto pub = TreeKEMPublicKey{ suite };
  for (uint32_t i = 0; i < size.val; i++) {
    // Add a leaf
    auto [_init_priv_before, _sig_priv_before, leaf_before_] = new_leaf_node();
    auto leaf_before = leaf_before_;
    silence_unused(_init_priv_before);
    silence_unused(_sig_priv_before);

    auto index = LeafIndex(i);

    auto add_index = pub.add_leaf(leaf_before);
    REQUIRE(add_index == index);

    auto found = pub.find(leaf_before);
    REQUIRE(found);
    REQUIRE(found == index);

    auto found_leaf = pub.leaf_node(index);
    REQUIRE(found_leaf);
    REQUIRE(found_leaf == leaf_before);

    // Manually construct a direct path to populate nodes above the new leaf
    const auto [_init_priv_after, sig_priv_after, leaf_after_] =
      new_leaf_node();
    const auto leaf_after = leaf_after_;
    auto path = UpdatePath{ leaf_after, {} };
    auto dp = pub.filtered_direct_path(NodeIndex(index));
    while (path.nodes.size() < dp.size()) {
      auto node_pub = HPKEPrivateKey::generate(suite).public_key;
      // C++17 doesn't allow aggregate initialization in emplace()
      // NOLINTNEXTLINE(hicpp-use-emplace,modernize-use-emplace)
      path.nodes.push_back({ node_pub, {} });
    }

    path.leaf_node.sign(suite, sig_priv_after, std::nullopt);

    // Merge the direct path (ignoring parent hash validity)
    pub.merge(index, path);

    const auto& re_signed_leaf = path.leaf_node;
    found = pub.find(re_signed_leaf);
    REQUIRE(found);
    REQUIRE(found == index);
    for (const auto& [n_, _res] : dp) {
      auto n = n_;
      REQUIRE(pub.node_at(n).node);
    }

    found_leaf = pub.leaf_node(index);
    REQUIRE(found_leaf);
    REQUIRE(found_leaf == re_signed_leaf);
  }

  // Remove a node and verify that the resolution comes out right
  pub.blank_path(removed);
  REQUIRE_FALSE(pub.leaf_node(removed));
  REQUIRE(root_resolution == pub.resolve(NodeIndex::root(size)));
}

TEST_CASE_METHOD(TreeKEMTest, "TreeKEM encap/decap")
{
  const auto size = LeafCount{ 10 };

  auto privs = std::vector<TreeKEMPrivateKey>{};
  auto pubs = std::vector<TreeKEMPublicKey>{};
  auto sig_privs = std::vector<SignaturePrivateKey>{};

  // Add the first member
  auto [init_priv_0, sig_priv_0, leaf0] = new_leaf_node();
  sig_privs.push_back(sig_priv_0);

  auto pub = TreeKEMPublicKey{ suite };
  auto index_0 = pub.add_leaf(leaf0);
  pubs.push_back(pub);
  REQUIRE(index_0 == LeafIndex{ 0 });

  auto priv = TreeKEMPrivateKey::solo(suite, index_0, init_priv_0);
  privs.push_back(priv);
  REQUIRE(priv.consistent(pub));

  auto group_id = from_ascii("group");
  for (uint32_t i = 0; i < size.val - 2; i++) {
    auto adder = LeafIndex{ i };
    auto joiner = LeafIndex{ i + 1 };
    auto context = bytes{ uint8_t(i) };
    auto [init_priv, sig_priv, leaf] = new_leaf_node();
    sig_privs.push_back(sig_priv);

    // Add the new joiner
    auto index = pubs[i].add_leaf(leaf);
    REQUIRE(index == joiner);

    auto leaf_secret = random_bytes(32);
    pubs[i].set_hash_all();
    privs[i] = pubs[i].update(adder, leaf_secret, group_id, sig_privs[i], {});
    auto path = pubs[i].encap(privs[i], context, {});
    REQUIRE(pubs[i].parent_hash_valid(adder, path));

    auto [overlap, path_secret, ok_] = privs[i].shared_path_secret(joiner);
    auto ok = ok_;
    REQUIRE(ok);

    REQUIRE(privs[i].consistent(pubs[i]));

    // New joiner initializes their private key
    auto joiner_priv = TreeKEMPrivateKey::joiner(
      pubs[i], joiner, init_priv, overlap, path_secret);
    privs.push_back(joiner_priv);
    pubs.push_back(pubs[i]);
    REQUIRE(privs[i + 1].consistent(privs[i]));
    REQUIRE(privs[i + 1].consistent(pubs[i + 1]));

    // Other members update via decap()
    for (uint32_t j = 0; j < i; j++) {
      pubs[j].add_leaf(leaf);
      pubs[j].set_hash_all();
      privs[j].decap(adder, pubs[j], context, path, {});
      pubs[j].merge(adder, path);

      REQUIRE(privs[j].consistent(privs[i]));
      REQUIRE(privs[j].consistent(pubs[j]));
    }
  }

  // XXX(RLB) The below test probably doesn't belong here, but we have a nice
  // properly-created tree here, so it's convenient to use it for testing tree
  // slices.

  // Verify that all slices of the tree have the correct tree hash
  auto original = pubs[0];
  original.set_hash_all();
  const auto tree_hash = original.root_hash();
  auto slices = std::vector<TreeSlice>{};
  for (uint32_t i = 0; i < original.size.val; i++) {
    auto slice = original.extract_slice(LeafIndex{ i });
    REQUIRE(slice.tree_hash(suite) == tree_hash);

    slices.push_back(slice);
  }

  // Verify that the tree can be reassembled from the slices
  auto reconstructed = TreeKEMPublicKey(suite, slices[0]);
  for (uint32_t i = 1; i < slices.size(); i++) {
    reconstructed.implant_slice(slices[i]);
  }

  reconstructed.set_hash_all();
  REQUIRE(reconstructed.root_hash() == tree_hash);
  REQUIRE(reconstructed.parent_hash_valid());
}

TEST_CASE_METHOD(TreeKEMTest, "TreeKEM slice_path skips the commit's joiners")
{
  // Issue #474. A committer encrypts each path secret to the resolution of
  // the copath node less the members the commit itself adds, since a joiner
  // gets the path secret through its path secret rather than the UpdatePath.
  // encap() and decap() both remove those leaves before they index
  // encrypted_path_secret. slice_path() did not, so it counted positions in
  // the full resolution and handed back another member's ciphertext, or
  // threw std::out_of_range once the index ran past the end.
  auto group_id = from_ascii("group");
  auto context = bytes{ 0x42 };

  // A adds B, C, D and E, so that the leaves 0..4 are all populated. The
  // tree is advanced by update(), which merges the committer's new leaf and
  // path itself; the path encap() returns only carries the ciphertexts.
  auto [init_priv_a, sig_priv_a, leaf_a] = new_leaf_node();
  auto pub = TreeKEMPublicKey{ suite };
  pub.add_leaf(leaf_a);
  auto priv = TreeKEMPrivateKey::solo(suite, LeafIndex{ 0 }, init_priv_a);
  auto sig_privs = std::vector<SignaturePrivateKey>{ sig_priv_a };

  for (uint32_t i = 0; i < 4; i++) {
    auto [init_priv, sig_priv, leaf] = new_leaf_node();
    silence_unused(init_priv);
    sig_privs.push_back(sig_priv);
    pub.add_leaf(leaf);
    pub.set_hash_all();
    priv =
      pub.update(LeafIndex{ 0 }, random_bytes(32), group_id, sig_privs[0], {});
    silence_unused(pub.encap(priv, context, {}));
  }

  // E removes B. Only E's own path is refreshed, so the nodes above B stay
  // blank and the resolution of the root's copath is the leaves 0, 2, 3, 4.
  const auto e = LeafIndex{ 4 };
  const auto b = LeafIndex{ 1 };
  pub.blank_path(b);
  pub.set_hash_all();
  priv = pub.update(e, random_bytes(32), group_id, sig_privs[4], {});
  silence_unused(pub.encap(priv, context, {}));

  // E adds X, who takes B's old leaf. The path secret for the root is
  // encrypted to that resolution without X: three ciphertexts.
  const auto x = LeafIndex{ 1 };
  auto [init_priv_x, sig_priv_x, leaf_x] = new_leaf_node();
  silence_unused(init_priv_x);
  silence_unused(sig_priv_x);
  pub.add_leaf(leaf_x);
  pub.set_hash_all();
  priv = pub.update(e, random_bytes(32), group_id, sig_privs[4], {});
  auto path = pub.encap(priv, context, { x });

  // The tree is as the issue describes it. E's filtered direct path has a
  // single level, whose copath resolves to the leaves 0, 1, 2 and 3. E adds
  // X, who takes leaf 1, and the path secret for that level was encrypted to
  // the other three. The resolution is thus one longer than the list of
  // ciphertexts, and the two line up only up to X's position.
  const auto fdp = pub.filtered_direct_path(NodeIndex(e));
  REQUIRE(fdp.size() == 1);
  const auto& [level, resolution] = fdp.at(0);
  silence_unused(level);
  REQUIRE(resolution == std::vector<NodeIndex>{ NodeIndex(LeafIndex{ 0 }),
                                                NodeIndex(LeafIndex{ 1 }),
                                                NodeIndex(LeafIndex{ 2 }),
                                                NodeIndex(LeafIndex{ 3 }) });
  REQUIRE(path.nodes.at(0).encrypted_path_secret.size() == 3);

  // decap_coords() is the reference here: it is what State::handle() uses to
  // find a member's ciphertext, and it takes the joiners into account. For
  // leaf 2 and leaf 3, that index is one less than their position in the
  // full resolution.
  const auto coords_for = [&](LeafIndex to) {
    return pub.decap_coords(to, e, { x });
  };
  REQUIRE(coords_for(LeafIndex{ 0 }).resolution_node_index == 0);
  REQUIRE(coords_for(LeafIndex{ 2 }).resolution_node_index == 1);
  REQUIRE(coords_for(LeafIndex{ 3 }).resolution_node_index == 2);

  // slice_path() has to hand back the same ciphertext for each of them.
  auto recipients = std::vector<LeafIndex>{};
  for (uint32_t i : { 0u, 2u, 3u }) {
    recipients.push_back(LeafIndex{ i });
  }
  for (const auto& to : recipients) {
    CAPTURE(to.val);
    const auto coords = coords_for(to);
    const auto expected =
      path.nodes.at(coords.ancestor_node_index)
        .encrypted_path_secret.at(coords.resolution_node_index);

    const auto [ciphertext, resolution_node] =
      pub.slice_path(path, e, to, { x });
    REQUIRE(resolution_node == coords.resolution_node);
    REQUIRE(ciphertext == expected);
  }

  // A commit that adds no one has nothing to leave out, so the overload that
  // takes no joiners has to keep working for the leaves it was written for.
  priv = pub.update(e, random_bytes(32), group_id, sig_privs[4], {});
  const auto plain_path = pub.encap(priv, context, {});
  for (const auto& to : recipients) {
    CAPTURE(to.val);
    const auto coords = pub.decap_coords(to, e, {});
    const auto expected =
      plain_path.nodes.at(coords.ancestor_node_index)
        .encrypted_path_secret.at(coords.resolution_node_index);

    const auto [ciphertext, resolution_node] =
      pub.slice_path(plain_path, e, to);
    REQUIRE(resolution_node == coords.resolution_node);
    REQUIRE(ciphertext == expected);
  }

  // A recipient that is in none of the resolutions has no ciphertext. That
  // has always been a ProtocolError, and it stays one rather than becoming
  // whatever the index lookup happens to throw.
  REQUIRE_THROWS_AS(pub.slice_path(plain_path, e, e), ProtocolError);
}

TEST_CASE("TreeKEM Interop", "[.][all]")
{
  for (auto suite : all_supported_cipher_suites) {
    for (auto structure : treekem_test_tree_structures) {
      auto tv = TreeKEMTestVector{ suite, structure };
      REQUIRE(tv.verify() == std::nullopt);
    }
  }
}

TEST_CASE_METHOD(TreeKEMTest,
                 "Security: Reject malformed TreeSlice with zero n_leaves")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 0 };
  slice.n_leaves = LeafCount{ 0 };

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE_METHOD(TreeKEMTest,
                 "Security: Reject malformed TreeSlice with excessive n_leaves")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 0 };
  slice.n_leaves = LeafCount{ 0x40000001u };

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE_METHOD(
  TreeKEMTest,
  "Security: Reject malformed TreeSlice with n_leaves exceeding limit")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 0 };
  slice.n_leaves = LeafCount{ 100001 };

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE_METHOD(
  TreeKEMTest,
  "Security: Accept well-formed TreeSlice at n_leaves limit boundary")
{
  const auto n_leaves = LeafCount{ 100000 };
  const auto leaf_index = LeafIndex{ 0 };
  const auto n = NodeIndex(leaf_index);

  auto dirpath = n.dirpath(n_leaves);
  dirpath.insert(dirpath.begin(), n);
  const auto copath = n.copath(n_leaves);

  TreeSlice slice;
  slice.leaf_index = leaf_index;
  slice.n_leaves = n_leaves;
  slice.direct_path_nodes = std::vector<OptionalNode>(dirpath.size());
  slice.copath_hashes = std::vector<bytes>(copath.size());

  REQUIRE_NOTHROW(TreeKEMPublicKey(suite, slice));
}

TEST_CASE_METHOD(
  TreeKEMTest,
  "Security: Reject malformed TreeSlice with leaf_index out of bounds")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 10 };
  slice.n_leaves = LeafCount{ 5 };

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE_METHOD(
  TreeKEMTest,
  "Security: Reject malformed TreeSlice with oversized direct_path")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 0 };
  slice.n_leaves = LeafCount{ 10 };

  for (size_t i = 0; i < 22; ++i) {
    slice.direct_path_nodes.push_back(OptionalNode{});
  }

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE_METHOD(TreeKEMTest,
                 "Security: Reject malformed TreeSlice with oversized copath")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 0 };
  slice.n_leaves = LeafCount{ 10 };

  for (size_t i = 0; i < 21; ++i) {
    slice.copath_hashes.push_back(bytes{});
  }

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE_METHOD(TreeKEMTest,
                 "Security: Reject TreeSlice with mismatched direct_path size")
{
  TreeSlice slice;
  slice.leaf_index = LeafIndex{ 0 };
  slice.n_leaves = LeafCount{ 100 };

  for (size_t i = 0; i < 5; ++i) {
    slice.direct_path_nodes.push_back(OptionalNode{});
  }

  REQUIRE_THROWS_AS(TreeKEMPublicKey(suite, slice), InvalidParameterError);
}

TEST_CASE("Security: log2 does not infinite loop on large values")
{
  auto root_index = NodeIndex::root(LeafCount{ 1000 });
  REQUIRE(root_index.val > 0);

  auto root_index2 = NodeIndex::root(LeafCount{ 99999 });
  REQUIRE(root_index2.val > 0);
}

TEST_CASE("Security: log2 does not infinite loop when the shift count "
          "reaches the type width")
{
  // NodeCount(LeafCount{0x40000001}) is 0x80000001, which has bit 31 set.
  // Before the fix, log2() kept shifting past bit width 32, and on
  // platforms where shifting a uint32_t by 32 wraps around (undefined
  // behavior treated as shift-by-0), this caused an infinite loop.
  auto root_index = NodeIndex::root(LeafCount{ 0x40000001u });
  REQUIRE(root_index.val > 0);

  // The theoretical maximum, to exercise the boundary case directly.
  auto root_index2 = NodeIndex::root(LeafCount{ 0xFFFFFFFFu });
  REQUIRE(root_index2.val > 0);
}
