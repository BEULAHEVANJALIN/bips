"""Independent BIP327 v1.0.5 compatibility adapter and root-level interop tests.

Uses authentic, byte-identical upstream BIP327 v1.0.5 vectors pinned at
commit 61a775497f821b5e985c132c3d5a01f9272d9d60 and the unmodified upstream
bip-0327/reference.py implementation.

Sections:
  1. Integrity check of authentic upstream BIP327 v1.0.5 vectors & reference.py.
  2. Original-order authentic BIP327 v1.0.5 verification against upstream reference.
  3. Direct NestedMuSig2 verification on authentic BIP327 v1.0.5 vectors
     (preserving original key order and published expected outputs).
  4. Explicitly distinguished sorted-order NestedMuSig2 (Lambda = 1) comparisons
     against unmodified upstream BIP327 on KeySort-ed key lists.
  5. Root-level interoperability tests between NestedMuSig2 subgroups and the
     unmodified upstream BIP327 reference implementation (both vector replay and
     live mixed-participant signing sessions).
"""

import hashlib
import importlib.util
import json
import secrets
import sys
from pathlib import Path
from typing import Optional

COMPAT_DIR = Path(__file__).resolve().parent
VECTORS_DIR = COMPAT_DIR / "vectors"
NMS2_ROOT = COMPAT_DIR.parent.parent
REPO_ROOT = NMS2_ROOT.parent
MULTI_VECTORS_DIR = NMS2_ROOT / "tests" / "multi-level-tests" / "vectors"

sys.path.insert(0, str(NMS2_ROOT))
sys.path.insert(0, str(NMS2_ROOT / "tests" / "multi-level-tests"))

import reference as nested_ref
from tree import parse_forest


def load_upstream_bip327():
    ref_path = REPO_ROOT / "bip-0327" / "reference.py"
    spec = importlib.util.spec_from_file_location("upstream_bip327_ref", ref_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, ref_path


bip327_ref, BIP327_REF_PATH = load_upstream_bip327()


def fromhex_all(items):
    return [bytes.fromhex(x) for x in items]


def extract_psig(sign_ret):
    """Handle both (x_R, psig) tuple (pre-Stage C) and raw 32-byte psig."""
    if isinstance(sign_ret, tuple):
        return sign_ret[1]
    return sign_ret


def schnorr_verify_anylen(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    """BIP340 verification supporting arbitrary-length messages."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    P = bip327_ref.lift_x(pubkey)
    r = bip327_ref.int_from_bytes(sig[0:32])
    s = bip327_ref.int_from_bytes(sig[32:64])
    if P is None or r >= bip327_ref.p or s >= bip327_ref.n:
        return False
    e = bip327_ref.int_from_bytes(
        bip327_ref.tagged_hash("BIP0340/challenge", sig[0:32] + pubkey + msg)
    ) % bip327_ref.n
    R = bip327_ref.point_add(
        bip327_ref.point_mul(bip327_ref.G, s),
        bip327_ref.point_mul(P, bip327_ref.n - e),
    )
    return R is not None and bip327_ref.has_even_y(R) and bip327_ref.x(R) == r


def assert_raises(exception, try_fn, except_fn):
    raised = False
    try:
        try_fn()
    except exception as e:
        raised = True
        assert except_fn(e), f"Unexpected exception payload: {e!r}"
    except BaseException as e:
        raise AssertionError(f"Wrong exception type raised: {type(e).__name__}: {e}")
    if not raised:
        raise AssertionError("Expected exception was not raised.")


def get_error_details(test_case, ref_mod):
    error = test_case["error"]
    if error["type"] == "invalid_contribution":
        exc = ref_mod.InvalidContributionError
        if "contrib" in error:
            fn = lambda e: e.signer == error["signer"] and e.contrib == error["contrib"]
        else:
            fn = lambda e: e.signer == error["signer"]
    elif error["type"] == "value":
        exc = ValueError
        fn = lambda e: str(e) == error["message"]
    else:
        raise RuntimeError(f"Invalid error type: {error['type']}")
    return exc, fn


def remove_one_occurrence(pubkeys, target):
    out = list(pubkeys)
    idx = out.index(target)
    del out[idx]
    return out


# ---------------------------------------------------------------------------
# 1. Manifest & SHA-256 integrity verification
# ---------------------------------------------------------------------------
def test_manifest_integrity():
    manifest = json.loads((COMPAT_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
    ref_bytes = BIP327_REF_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(ref_bytes).hexdigest() == manifest["reference_py_sha256"], (
        "Upstream bip-0327/reference.py SHA-256 mismatch against pinned v1.0.5 commit"
    )
    for name, expected_hash in manifest["vectors_sha256"].items():
        raw = (VECTORS_DIR / name).read_bytes().replace(b"\r\n", b"\n")
        actual = hashlib.sha256(raw).hexdigest()
        assert actual == expected_hash, f"Vector {name} modified from upstream v1.0.5"
    return len(manifest["vectors_sha256"])


# ---------------------------------------------------------------------------
# 2 & 3. Direct authentic BIP327 v1.0.5 primitive tests (original key order)
# ---------------------------------------------------------------------------
def test_authentic_key_sort():
    data = json.loads((VECTORS_DIR / "key_sort_vectors.json").read_text())
    X = fromhex_all(data["pubkeys"])
    X_sorted = fromhex_all(data["sorted_pubkeys"])
    assert bip327_ref.key_sort(list(X)) == X_sorted
    assert nested_ref.key_sort(list(X)) == X_sorted
    return 1


def test_authentic_key_agg():
    data = json.loads((VECTORS_DIR / "key_agg_vectors.json").read_text())
    X = fromhex_all(data["pubkeys"])
    T = fromhex_all(data["tweaks"])
    count = 0
    for tc in data["valid_test_cases"]:
        pks = [X[i] for i in tc["key_indices"]]
        expected = bytes.fromhex(tc["expected"])
        assert bip327_ref.get_xonly_pk(bip327_ref.key_agg(pks)) == expected
        assert nested_ref.get_xonly_pk(nested_ref.key_agg(pks)) == expected
        count += 1
    for tc in data["error_test_cases"]:
        pks = [X[i] for i in tc["key_indices"]]
        tweaks = [T[i] for i in tc["tweak_indices"]]
        is_xonly = tc["is_xonly"]
        exc_b, fn_b = get_error_details(tc, bip327_ref)
        assert_raises(exc_b, lambda: bip327_ref.key_agg_and_tweak(pks, tweaks, is_xonly), fn_b)
        exc_n, fn_n = get_error_details(tc, nested_ref)
        assert_raises(exc_n, lambda: nested_ref.apply_tweaks(nested_ref.key_agg(pks), tweaks, is_xonly), fn_n)
        count += 1
    return count


def test_authentic_nonce_gen():
    data = json.loads((VECTORS_DIR / "nonce_gen_vectors.json").read_text())
    count = 0
    for tc in data["test_cases"]:
        get = lambda k: None if tc[k] is None else bytes.fromhex(tc[k])
        rand_ = get("rand_")
        sk = get("sk")
        pk = nested_ref.PlainPk(get("pk"))
        aggpk = None if tc["aggpk"] is None else nested_ref.XonlyPk(get("aggpk"))
        msg = get("msg")
        extra_in = get("extra_in")
        exp_sec = get("expected_secnonce")
        exp_pub = get("expected_pubnonce")
        assert bip327_ref.nonce_gen_internal(rand_, sk, pk, aggpk, msg, extra_in) == (exp_sec, exp_pub)
        assert nested_ref.nonce_gen_internal(rand_, sk, pk, aggpk, msg, extra_in) == (exp_sec, exp_pub)
        count += 1
    return count


def test_authentic_nonce_agg():
    data = json.loads((VECTORS_DIR / "nonce_agg_vectors.json").read_text())
    pnonces = fromhex_all(data["pnonces"])
    count = 0
    for tc in data["valid_test_cases"]:
        pn = [pnonces[i] for i in tc["pnonce_indices"]]
        expected = bytes.fromhex(tc["expected"])
        assert bip327_ref.nonce_agg(pn) == expected
        assert nested_ref.nonce_agg(pn) == expected
        count += 1
    for tc in data["error_test_cases"]:
        pn = [pnonces[i] for i in tc["pnonce_indices"]]
        exc_b, fn_b = get_error_details(tc, bip327_ref)
        assert_raises(exc_b, lambda: bip327_ref.nonce_agg(pn), fn_b)
        exc_n, fn_n = get_error_details(tc, nested_ref)
        assert_raises(exc_n, lambda: nested_ref.nonce_agg(pn), fn_n)
        count += 1
    return count


def test_authentic_sig_agg():
    """Original key ordering & published expected outputs for BIP327 v1.0.5 sig_agg."""
    data = json.loads((VECTORS_DIR / "sig_agg_vectors.json").read_text())
    X = fromhex_all(data["pubkeys"])
    pnonces = fromhex_all(data["pnonces"])
    tweaks_pool = fromhex_all(data["tweaks"])
    psigs_pool = fromhex_all(data["psigs"])
    msg = bytes.fromhex(data["msg"])

    count = 0
    for tc in data["valid_test_cases"]:
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        aggnonce = bytes.fromhex(tc["aggnonce"])
        assert aggnonce == bip327_ref.nonce_agg(pn) == nested_ref.nonce_agg(pn)
        pks = [X[i] for i in tc["key_indices"]]
        tweaks = [tweaks_pool[i] for i in tc["tweak_indices"]]
        is_xonly = tc["is_xonly"]
        psigs = [psigs_pool[i] for i in tc["psig_indices"]]
        expected = bytes.fromhex(tc["expected"])

        # 1) Unmodified upstream BIP327 in original key order
        b_ctx = bip327_ref.SessionContext(aggnonce, pks, tweaks, is_xonly, msg)
        b_sig = bip327_ref.partial_sig_agg(psigs, b_ctx)
        assert b_sig == expected
        aggpk = bip327_ref.get_xonly_pk(bip327_ref.key_agg_and_tweak(pks, tweaks, is_xonly))
        assert schnorr_verify_anylen(msg, aggpk, b_sig)

        # 2) NestedMuSig2 root aggregation in original key order (deriving R from BIP327 root session)
        (_, _, _, _, R, _) = bip327_ref.get_session_values(b_ctx)
        x_r = nested_ref.xbytes(R)
        n_keyagg = nested_ref.key_agg(pks)
        n_ctx = nested_ref.SessionContext([aggnonce], [pks], tweaks, is_xonly, msg)
        s_bytes = nested_ref.partial_sig_agg(psigs, x_r, n_ctx, n_keyagg)
        assert x_r + s_bytes == expected
        count += 1

    for tc in data["error_test_cases"]:
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        aggnonce = bip327_ref.nonce_agg(pn)
        pks = [X[i] for i in tc["key_indices"]]
        tweaks = [tweaks_pool[i] for i in tc["tweak_indices"]]
        is_xonly = tc["is_xonly"]
        psigs = [psigs_pool[i] for i in tc["psig_indices"]]
        b_ctx = bip327_ref.SessionContext(aggnonce, pks, tweaks, is_xonly, msg)
        exc_b, fn_b = get_error_details(tc, bip327_ref)
        assert_raises(exc_b, lambda: bip327_ref.partial_sig_agg(psigs, b_ctx), fn_b)

        (_, _, _, _, R, _) = bip327_ref.get_session_values(b_ctx)
        x_r = nested_ref.xbytes(R)
        n_keyagg = nested_ref.key_agg(pks)
        n_ctx = nested_ref.SessionContext([aggnonce], [pks], tweaks, is_xonly, msg)
        exc_n, fn_n = get_error_details(tc, nested_ref)
        assert_raises(exc_n, lambda: nested_ref.partial_sig_agg(psigs, x_r, n_ctx, n_keyagg), fn_n)
        count += 1
    return count


# ---------------------------------------------------------------------------
# 4. Authentic original-order vs explicitly sorted-order sign/verify & tweak
# ---------------------------------------------------------------------------
def test_sign_verify_original_and_sorted():
    data = json.loads((VECTORS_DIR / "sign_verify_vectors.json").read_text())
    sk = bytes.fromhex(data["sk"])
    X = fromhex_all(data["pubkeys"])
    secnonces = fromhex_all(data["secnonces"])
    pnonces = fromhex_all(data["pnonces"])
    aggnonces = fromhex_all(data["aggnonces"])
    msgs = fromhex_all(data["msgs"])

    stats = {"original_order_published": 0, "direct_sorted_published": 0, "sorted_order_comparison": 0, "errors_checked": 0, "skipped_unrepresentable": 0}

    for tc in data["valid_test_cases"]:
        pks = [X[i] for i in tc["key_indices"]]
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        aggnonce = aggnonces[tc["aggnonce_index"]]
        msg = msgs[tc["msg_index"]]
        signer_index = tc["signer_index"]
        published = bytes.fromhex(tc["expected"])

        # A. Authentic original-order check on unmodified upstream BIP327
        b_ctx_orig = bip327_ref.SessionContext(aggnonce, pks, [], [], msg)
        b_psig_orig = bip327_ref.sign(bytearray(secnonces[0]), sk, b_ctx_orig)
        assert b_psig_orig == published
        assert bip327_ref.partial_sig_verify(published, pn, pks, [], [], msg, signer_index)
        stats["original_order_published"] += 1

        # B. NestedMuSig2 Lambda=1 on KeySort-ed key list
        sorted_pks = sorted(pks)
        other_pks = remove_one_occurrence(pks, pks[signer_index])
        n_ctx = nested_ref.SessionContext([aggnonce], [other_pks], [], [], msg)
        n_psig = extract_psig(nested_ref.sign(bytearray(secnonces[0]), sk, n_ctx))

        # If the upstream vector's own key order is ALREADY KeySort-ed,
        # NestedMuSig2 MUST reproduce the published expected output verbatim!
        if pks == sorted_pks:
            assert n_psig == published, f"Already-sorted vector mismatch: {tc.get('comment')}"
            stats["direct_sorted_published"] += 1

        # Explicitly distinguished sorted-order comparison against upstream BIP327
        sorted_pairs = sorted(zip(pks, pn), key=lambda pair: pair[0])
        sorted_pks_pair = [p for p, _ in sorted_pairs]
        sorted_pn_pair = [n for _, n in sorted_pairs]
        sorted_signer_idx = sorted_pks_pair.index(pks[signer_index])
        b_ctx_sorted = bip327_ref.SessionContext(aggnonce, sorted_pks_pair, [], [], msg)
        b_psig_sorted = bip327_ref.sign(bytearray(secnonces[0]), sk, b_ctx_sorted)

        assert n_psig == b_psig_sorted
        assert nested_ref.partial_sig_verify(b_psig_sorted, pn[signer_index], pks[signer_index], n_ctx)
        assert bip327_ref.partial_sig_verify(n_psig, sorted_pn_pair, sorted_pks_pair, [], [], msg, sorted_signer_idx)
        stats["sorted_order_comparison"] += 1

    for tc in data["sign_error_test_cases"]:
        pks = [X[i] for i in tc["key_indices"]]
        aggnonce = aggnonces[tc["aggnonce_index"]]
        msg = msgs[tc["msg_index"]]
        secnonce_raw = secnonces[tc["secnonce_index"]]

        # Authentic original-order upstream check
        b_ctx = bip327_ref.SessionContext(aggnonce, pks, [], [], msg)
        exc_b, fn_b = get_error_details(tc, bip327_ref)
        assert_raises(exc_b, lambda: bip327_ref.sign(bytearray(secnonce_raw), sk, b_ctx), fn_b)

        # NestedMuSig2 check: signer's pk is implicitly inserted into L_0, so
        # "signer's public key is not in the list" is unrepresentable by construction.
        my_pk = nested_ref.individual_pk(sk)
        if my_pk not in pks:
            stats["skipped_unrepresentable"] += 1
            continue
        other_pks = remove_one_occurrence(pks, my_pk)
        n_ctx = nested_ref.SessionContext([aggnonce], [other_pks], [], [], msg)
        exc_n, fn_n = get_error_details(tc, nested_ref)
        if tc["error"].get("contrib") == "aggnonce":
            fn_n = lambda e: e.signer == 0 and e.contrib == "aggnonce"
        elif tc["error"].get("contrib") == "pubkey":
            bad_pk = pks[tc["error"]["signer"]]
            expected_sorted_idx = sorted(pks).index(bad_pk)
            fn_n = lambda e, idx=expected_sorted_idx: e.signer == idx and e.contrib == "pubkey"
        assert_raises(exc_n, lambda: nested_ref.sign(bytearray(secnonce_raw), sk, n_ctx), fn_n)
        stats["errors_checked"] += 1

    for tc in data["verify_fail_test_cases"]:
        sig = bytes.fromhex(tc["sig"])
        pks = [X[i] for i in tc["key_indices"]]
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        msg = msgs[tc["msg_index"]]
        si = tc["signer_index"]
        assert not bip327_ref.partial_sig_verify(sig, pn, pks, [], [], msg, si)
        other_pks = remove_one_occurrence(pks, pks[si])
        n_ctx = nested_ref.SessionContext([nested_ref.nonce_agg(pn)], [other_pks], [], [], msg)
        assert not nested_ref.partial_sig_verify(sig, pn[si], pks[si], n_ctx)
        stats["errors_checked"] += 1

    for tc in data["verify_error_test_cases"]:
        sig = bytes.fromhex(tc["sig"])
        pks = [X[i] for i in tc["key_indices"]]
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        msg = msgs[tc["msg_index"]]
        si = tc["signer_index"]
        exc_b, fn_b = get_error_details(tc, bip327_ref)
        assert_raises(exc_b, lambda: bip327_ref.partial_sig_verify(sig, pn, pks, [], [], msg, si), fn_b)
        other_pks = remove_one_occurrence(pks, pks[si])
        exc_n, fn_n = get_error_details(tc, nested_ref)
        if tc["error"].get("contrib") == "pubkey":
            bad_pk = pks[tc["error"]["signer"]]
            expected_sorted_idx = sorted(pks).index(bad_pk)
            fn_n = lambda e, idx=expected_sorted_idx: e.signer == idx and e.contrib == "pubkey"
        def _run_nested_verify():
            n_ctx = nested_ref.SessionContext([nested_ref.nonce_agg(pn)], [other_pks], [], [], msg)
            nested_ref.partial_sig_verify(sig, pn[si], pks[si], n_ctx)
        assert_raises(exc_n, _run_nested_verify, fn_n)
        stats["errors_checked"] += 1

    return stats


def test_tweak_original_and_sorted():
    data = json.loads((VECTORS_DIR / "tweak_vectors.json").read_text())
    sk = bytes.fromhex(data["sk"])
    X = fromhex_all(data["pubkeys"])
    secnonce = bytes.fromhex(data["secnonce"])
    pnonces = fromhex_all(data["pnonces"])
    tweaks_pool = fromhex_all(data["tweaks"])
    msg = bytes.fromhex(data["msg"])

    stats = {"original_order_published": 0, "direct_sorted_published": 0, "sorted_order_comparison": 0, "errors_checked": 0}
    for tc in data["valid_test_cases"]:
        pks = [X[i] for i in tc["key_indices"]]
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        tweaks = [tweaks_pool[i] for i in tc["tweak_indices"]]
        is_xonly = tc["is_xonly"]
        si = tc["signer_index"]
        published = bytes.fromhex(tc["expected"])
        aggnonce = bip327_ref.nonce_agg(pn)

        # A. Authentic original-order upstream check
        b_ctx_orig = bip327_ref.SessionContext(aggnonce, pks, tweaks, is_xonly, msg)
        b_psig_orig = bip327_ref.sign(bytearray(secnonce), sk, b_ctx_orig)
        assert b_psig_orig == published
        assert bip327_ref.partial_sig_verify(published, pn, pks, tweaks, is_xonly, msg, si)
        stats["original_order_published"] += 1

        # B. NestedMuSig2 Lambda=1 on KeySort-ed key list
        other_pks = remove_one_occurrence(pks, pks[si])
        n_ctx = nested_ref.SessionContext([aggnonce], [other_pks], tweaks, is_xonly, msg)
        n_psig = extract_psig(nested_ref.sign(bytearray(secnonce), sk, n_ctx))

        if pks == sorted(pks):
            assert n_psig == published
            stats["direct_sorted_published"] += 1

        sorted_pairs = sorted(zip(pks, pn), key=lambda pair: pair[0])
        sorted_pks_pair = [p for p, _ in sorted_pairs]
        sorted_pn_pair = [n for _, n in sorted_pairs]
        sorted_si = sorted_pks_pair.index(pks[si])
        b_ctx_sorted = bip327_ref.SessionContext(aggnonce, sorted_pks_pair, tweaks, is_xonly, msg)
        b_psig_sorted = bip327_ref.sign(bytearray(secnonce), sk, b_ctx_sorted)
        assert n_psig == b_psig_sorted
        assert nested_ref.partial_sig_verify(b_psig_sorted, pn[si], pks[si], n_ctx)
        assert bip327_ref.partial_sig_verify(n_psig, sorted_pn_pair, sorted_pks_pair, tweaks, is_xonly, msg, sorted_si)
        stats["sorted_order_comparison"] += 1

    for tc in data["error_test_cases"]:
        pks = [X[i] for i in tc["key_indices"]]
        pn = [pnonces[i] for i in tc["nonce_indices"]]
        tweaks = [tweaks_pool[i] for i in tc["tweak_indices"]]
        is_xonly = tc["is_xonly"]
        si = tc["signer_index"]
        aggnonce = bip327_ref.nonce_agg(pn)
        b_ctx = bip327_ref.SessionContext(aggnonce, pks, tweaks, is_xonly, msg)
        exc_b, fn_b = get_error_details(tc, bip327_ref)
        assert_raises(exc_b, lambda: bip327_ref.sign(bytearray(secnonce), sk, b_ctx), fn_b)

        other_pks = remove_one_occurrence(pks, pks[si])
        n_ctx = nested_ref.SessionContext([aggnonce], [other_pks], tweaks, is_xonly, msg)
        exc_n, fn_n = get_error_details(tc, nested_ref)
        assert_raises(exc_n, lambda: nested_ref.sign(bytearray(secnonce), sk, n_ctx), fn_n)
        stats["errors_checked"] += 1

    return stats


# ---------------------------------------------------------------------------
# 5. Root-level interoperability with unmodified upstream BIP327 reference
# ---------------------------------------------------------------------------
def test_root_interop_multi_level_vectors():
    """Verify every valid multi-level sig_agg vector at the root via unmodified BIP327."""
    vectors = json.loads((MULTI_VECTORS_DIR / "sig_agg_vectors.json").read_text())
    cases_checked = 0
    participants_verified = 0
    for case in vectors["valid_test_cases"]:
        nodes = dict(parse_forest(case["tree"]).walk())
        leaves = {p for p, nd in nodes.items() if nd.is_leaf()}
        for p in leaves:
            nodes[p].pk = nested_ref.PlainPk(bytes.fromhex(vectors["pubkeys"][case["leaf_key_indices"][p]]))
            nodes[p].out = bytes.fromhex(vectors["pubnonces"][case["leaf_nonce_indices"][p]])
        for p, nd in reversed(list(nodes.items())):
            if not nd.is_leaf():
                nd.keyagg_ctx = nested_ref.key_agg(nested_ref.key_sort([c.pk for c in nd.children]))
                nd.pk = nested_ref.PlainPk(nested_ref.cbytes(nd.keyagg_ctx.Q))
                nd.out_internal = nested_ref.nonce_agg([c.out for c in nd.children])
                if not nd.is_root:
                    nd.out = nested_ref.nonce_agg_ext(nd.out_internal, nd.keyagg_ctx.Q)

        tweaks = [bytes.fromhex(t) for t in case["tweaks"]]
        is_xonly = case["is_xonly"]
        msg = bytes.fromhex(vectors["msgs"][case["msg_index"]])
        psigs = {p: bytes.fromhex(vectors["psigs"][idx]) for p, idx in case["psig_indices"].items()}

        root = nodes["root"]
        # Sort root children by plain pubkey (KeySort order), retaining occurrence pairing
        root_children = sorted(
            [(c.pk, c.out, psigs[f"root/{c.value}"]) for c in root.children],
            key=lambda item: item[0],
        )
        root_pks = [bip327_ref.PlainPk(pk) for pk, _, _ in root_children]
        root_nonces = [nonce for _, nonce, _ in root_children]
        root_psigs = [ps for _, _, ps in root_children]

        # Unmodified upstream BIP327 key aggregation & nonce aggregation
        b_root_keyagg = bip327_ref.key_agg_and_tweak(root_pks, tweaks, is_xonly)
        n_root_keyagg = nested_ref.apply_tweaks(root.keyagg_ctx, tweaks, is_xonly)
        assert bip327_ref.get_xonly_pk(b_root_keyagg) == nested_ref.get_xonly_pk(n_root_keyagg)

        b_aggnonce = bip327_ref.nonce_agg(root_nonces)
        assert b_aggnonce == root.out_internal

        # Unmodified upstream BIP327 verifies every root participant (including nested subgroups!)
        for idx, psig in enumerate(root_psigs):
            assert bip327_ref.partial_sig_verify(psig, root_nonces, root_pks, tweaks, is_xonly, msg, idx), (
                f"{case['id']}: upstream BIP327 rejected root participant {idx}"
            )
            participants_verified += 1

        # Unmodified upstream BIP327 produces exact final 64-byte signature
        b_session_ctx = bip327_ref.SessionContext(b_aggnonce, root_pks, tweaks, is_xonly, msg)
        b_final_sig = bip327_ref.partial_sig_agg(root_psigs, b_session_ctx)
        assert b_final_sig == bytes.fromhex(case["expected"]["root"])
        assert bip327_ref.schnorr_verify(msg, bip327_ref.get_xonly_pk(b_root_keyagg), b_final_sig)
        cases_checked += 1
    return cases_checked, participants_verified


def test_root_interop_live_mixed_sessions():
    """Live sessions where a direct root signer runs ONLY unmodified BIP327 alongside nested subgroups."""
    # Deterministic seed for reproducible CPU-only tests
    def det_bytes(seed_label: str) -> bytes:
        return hashlib.sha256(seed_label.encode()).digest()

    scenarios = [
        ("depth2_untweaked_32b", [], [], det_bytes("msg-32")),
        ("depth2_plain_xonly_tweaks_32b", [det_bytes("tw1"), det_bytes("tw2")], [False, True], det_bytes("msg-32-tw")),
        ("depth2_xonly_plain_mixed_0b", [det_bytes("tw3"), det_bytes("tw4")], [True, False], b""),
        ("depth2_256b_msg", [det_bytes("tw5")], [True], bytes(range(256))),
    ]

    for name, tweaks, is_xonly, msg in scenarios:
        # Direct root participant C uses ONLY unmodified upstream BIP327
        sk_C = det_bytes(f"{name}-sk-C")
        pk_C = bip327_ref.individual_pk(sk_C)

        # Nested subgroup G(A, B) at depth 2 uses NestedMuSig2
        sk_A = det_bytes(f"{name}-sk-A")
        sk_B = det_bytes(f"{name}-sk-B")
        pk_A = nested_ref.individual_pk(sk_A)
        pk_B = nested_ref.individual_pk(sk_B)
        L_G = nested_ref.key_sort([pk_A, pk_B])
        keyagg_G = nested_ref.key_agg(L_G)
        pk_G = nested_ref.PlainPk(nested_ref.cbytes(keyagg_G.Q))

        # Root key aggregation (sorted via KeySort)
        L_0 = bip327_ref.key_sort([pk_C, bip327_ref.PlainPk(pk_G)])
        root_keyagg_tweaked = bip327_ref.key_agg_and_tweak(L_0, tweaks, is_xonly)
        root_aggpk = bip327_ref.get_xonly_pk(root_keyagg_tweaked)

        # Round 1: C uses unmodified BIP327 NonceGen; A & B use NestedMuSig2 NonceGen + NonceAggExt
        sec_C, pub_C = bip327_ref.nonce_gen_internal(det_bytes(f"{name}-rC"), sk_C, pk_C, root_aggpk, msg, None)
        sec_A, pub_A = nested_ref.nonce_gen_internal(det_bytes(f"{name}-rA"), sk_A, pk_A, nested_ref.XonlyPk(root_aggpk), msg, None)
        sec_B, pub_B = nested_ref.nonce_gen_internal(det_bytes(f"{name}-rB"), sk_B, pk_B, nested_ref.XonlyPk(root_aggpk), msg, None)

        out_G = nested_ref.nonce_agg([pub_A, pub_B])
        ext_G = nested_ref.nonce_agg_ext(out_G, keyagg_G.Q)

        # Root nonce aggregation in KeySort order
        root_items = sorted([(pk_C, pub_C), (pk_G, ext_G)], key=lambda x: x[0])
        root_pks = [bip327_ref.PlainPk(p) for p, _ in root_items]
        root_nonces = [n for _, n in root_items]
        out_0 = bip327_ref.nonce_agg(root_nonces)

        # Round 2: C signs with unmodified BIP327; A & B sign with NestedMuSig2
        b_session_ctx = bip327_ref.SessionContext(out_0, root_pks, tweaks, is_xonly, msg)
        psig_C = bip327_ref.sign(sec_C, sk_C, b_session_ctx)

        ctx_A = nested_ref.SessionContext([out_0, out_G], [[pk_C], [pk_B]], tweaks, is_xonly, msg)
        ctx_B = nested_ref.SessionContext([out_0, out_G], [[pk_C], [pk_A]], tweaks, is_xonly, msg)
        psig_A = extract_psig(nested_ref.sign(sec_A, sk_A, ctx_A))
        psig_B = extract_psig(nested_ref.sign(sec_B, sk_B, ctx_B))

        # Subgroup G aggregates A and B's partial signatures
        (_, _, _, _, R, _) = bip327_ref.get_session_values(b_session_ctx)
        psig_G = nested_ref.partial_sig_agg([psig_A, psig_B], nested_ref.xbytes(R))

        # Unmodified upstream BIP327 verifies BOTH C and nested subgroup G at root
        psig_map = {pk_C: psig_C, pk_G: psig_G}
        root_psigs = [psig_map[p] for p in root_pks]
        for idx, psig in enumerate(root_psigs):
            assert bip327_ref.partial_sig_verify(psig, root_nonces, root_pks, tweaks, is_xonly, msg, idx), (
                f"{name}: upstream BIP327 failed to verify root participant {idx}"
            )

        # Unmodified upstream BIP327 produces final BIP340 signature
        final_sig = bip327_ref.partial_sig_agg(root_psigs, b_session_ctx)
        assert schnorr_verify_anylen(msg, root_aggpk, final_sig), f"{name}: BIP340 verify failed"
        if len(msg) == 32:
            assert bip327_ref.schnorr_verify(msg, root_aggpk, final_sig)
    return len(scenarios)


def main():
    n_vec = test_manifest_integrity()
    n_ks = test_authentic_key_sort()
    n_ka = test_authentic_key_agg()
    n_ng = test_authentic_nonce_gen()
    n_na = test_authentic_nonce_agg()
    n_sa = test_authentic_sig_agg()
    sv_stats = test_sign_verify_original_and_sorted()
    tw_stats = test_tweak_original_and_sorted()
    n_ml_cases, n_ml_parts = test_root_interop_multi_level_vectors()
    n_live = test_root_interop_live_mixed_sessions()

    print(
        json.dumps(
            {
                "manifest_files_verified": n_vec,
                "key_sort_cases": n_ks,
                "key_agg_cases": n_ka,
                "nonce_gen_cases": n_ng,
                "nonce_agg_cases": n_na,
                "sig_agg_cases": n_sa,
                "sign_verify": sv_stats,
                "tweak": tw_stats,
                "root_interop_vector_cases": n_ml_cases,
                "root_interop_participants_verified": n_ml_parts,
                "root_interop_live_mixed_sessions": n_live,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
