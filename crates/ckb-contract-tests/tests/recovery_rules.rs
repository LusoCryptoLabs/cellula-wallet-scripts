//! Recovery rules of the lock:
//!
//! (1) Finalize refuses (UnknownAuthLibrary, 37) a committed authenticator set that names a
//!      verifier library the input Config does not already use. A quorum may rotate keys, not
//!      swap in a verifier it deployed itself.
//! (2) the rebuilt Config Cell is output 0 (PolicyViolation, 29 otherwise) for Propose, Cancel,
//!      Finalize and ConfigEdit. A second cell with the account's type hash is still refused by
//!      find_config_output (NotOneInOneOut, 28): ckb-testtool does not run TYPE_ID, so the
//!      lock's own uniqueness rule is what stops it here.
//!
//! Real signatures throughout: secp256k1 through `auth`, P-256 through `auth_libecc`. The only
//! stand-in is auth-deps/accept_all.so (built from test-libs/accept_all.c), a ckb-auth library
//! that accepts any signature: the verifier a quorum must not be able to bring in, (1) above.
//! Every refusal has a control of the same shape that passes.

use ckb_testtool::ckb_crypto::secp::{Generator, Privkey};
use ckb_testtool::ckb_error::Error;
use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{Cycle, DepType, TransactionBuilder, TransactionView},
    packed::*,
    prelude::*,
    H256,
};
use ckb_testtool::context::Context;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use smart_account_ckb_tests::*;

const DELAY: u64 = 100;
const ACCEPT_ALL_LIB: &str = "auth-deps/accept_all.so";

// Error codes (error.rs).
const AUTH_FAILED: i8 = 26;
const NOT_ONE_IN_ONE_OUT: i8 = 28;
const POLICY_VIOLATION: i8 = 29;
const BAD_PAYER: i8 = 41;
const TIMELOCK_NOT_MET: i8 = 31;
const PENDING_MISSING: i8 = 32;
const UNKNOWN_AUTH_LIBRARY: i8 = 37;

fn code_of<T>(r: &Result<T, Error>) -> Option<i8> {
    let msg = r.as_ref().err()?.to_string();
    let at = msg.find("error code ")? + "error code ".len();
    msg[at..].split(|c: char| !c.is_ascii_digit() && c != '-').next()?.parse().ok()
}

// ---- keys ----

/// A signer: secp256k1 through `auth`, or P-256 (passkey curve) through `auth_libecc`.
enum Key {
    K1(Privkey),
    R1(SigningKey),
}

impl Key {
    fn k1() -> Key {
        Key::K1(Generator::random_privkey())
    }
    fn r1(seed: u8) -> Key {
        Key::R1(SigningKey::from_slice(&[seed; 32]).unwrap())
    }
    fn pubkey64(sk: &SigningKey) -> Vec<u8> {
        sk.verifying_key().to_encoded_point(false).as_bytes()[1..65].to_vec()
    }
    /// The 61-byte record that lists this key, with the given per-tx cap.
    fn rec(&self, cap: u64) -> Vec<u8> {
        match self {
            Key::K1(k) => {
                let h: [u8; 20] = blake2b_256(&k.pubkey().unwrap().serialize())[0..20].try_into().unwrap();
                auth(0, h, cap)
            }
            Key::R1(sk) => {
                let h: [u8; 20] = blake2b_256(&Key::pubkey64(sk))[0..20].try_into().unwrap();
                auth_with_code(17, h, cap, &R1_DATA_HASH)
            }
        }
    }
    fn sig_len(&self) -> usize {
        match self {
            Key::K1(_) => 65,
            Key::R1(_) => 128,
        }
    }
    fn sign(&self, msg: &[u8; 32]) -> Vec<u8> {
        match self {
            Key::K1(k) => k.sign_recoverable(&H256::from(*msg)).unwrap().serialize(),
            Key::R1(sk) => {
                let sig: Signature = sk.sign_prehash(msg).unwrap();
                let mut v = Key::pubkey64(sk);
                v.extend_from_slice(&sig.to_bytes()[..]);
                v
            }
        }
    }
}

struct Keys {
    owner: Key, // the daily key, uncapped, listed in the Config
    g0: Key,    // guardian 0, secp256k1
    g1: Key,    // guardian 1, P-256 (so the guardians use a library no authenticator uses)
    stranger: Key,
}

impl Keys {
    fn new() -> Keys {
        Keys { owner: Key::k1(), g0: Key::k1(), g1: Key::r1(9), stranger: Key::k1() }
    }
    fn guards(&self) -> Vec<Vec<u8>> {
        vec![self.g0.rec(0), self.g1.rec(0)]
    }
    /// Config of the account with the given authenticators and pending root.
    fn cfg(&self, pending: Option<[u8; 32]>, auths: &[Vec<u8>]) -> Vec<u8> {
        config(1, 1, 2, DELAY, pending, auths, &self.guards())
    }
    fn base(&self) -> Vec<u8> {
        self.cfg(None, &[self.owner.rec(0)])
    }
}

// ---- lock field ----

enum Lf<'a> {
    /// mode, (index, key) signers: Propose 1, Cancel 2, ConfigEdit 4.
    Sigs(u8, Vec<(u8, &'a Key)>),
    Finalize(Vec<u8>),
}

impl Lf<'_> {
    fn encode(&self, msg: Option<&[u8; 32]>) -> Vec<u8> {
        match self {
            Lf::Sigs(mode, s) => {
                let sigs: Vec<(u8, Vec<u8>)> = s
                    .iter()
                    .map(|(i, k)| (*i, msg.map_or_else(|| vec![0u8; k.sig_len()], |m| k.sign(m))))
                    .collect();
                recover_witness(*mode, &sigs)
            }
            Lf::Finalize(region) => finalize_witness(region),
        }
    }
}

// ---- world ----

struct W {
    ctx: Context,
    lock: Script,
    cfg_type: Script,
    as_lock: Script,
    as_type: Script,
    deps: Vec<CellDep>,
    accept_all_hash: [u8; 32],
}

fn world() -> W {
    world_with(true)
}

/// `all`: every library this file uses. Otherwise only what the mainnet deploy ships (lock v9): the
/// lock and auth_libecc, plus the always-success script that stands for other parties' cells.
fn world_with(all: bool) -> W {
    let rd = |p: &str| -> Bytes { std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}")).into() };
    let accept_all = rd(ACCEPT_ALL_LIB);
    let accept_all_hash = blake2b256(&accept_all);
    let mut ctx = Context::default();
    let c = ctx.deploy_cell(rd(CONTRACT_BIN));
    let a = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
    let au = ctx.deploy_cell(rd("auth-deps/auth"));
    let r1 = ctx.deploy_cell(rd("auth-deps/auth_libecc"));
    let se = ctx.deploy_cell(rd("auth-deps/secp256k1_data_20210801"));
    let ev = ctx.deploy_cell(accept_all);
    let cfg_type = type_id_of(b"cfg-type-recovery-rules");
    let lock = ctx.build_script(&c, cfg_type.calc_script_hash().raw_data()).unwrap();
    let as_lock = ctx.build_script(&a, Bytes::from(vec![9u8])).unwrap();
    let as_type = ctx.build_script(&a, Bytes::from(vec![5u8])).unwrap();
    let dep = |op: OutPoint, t: DepType| CellDep::new_builder().out_point(op).dep_type(t.into()).build();
    let deps = if all {
        vec![
            dep(c, DepType::Code),
            dep(a, DepType::Code),
            dep(au, DepType::Code),
            dep(r1, DepType::Code),
            dep(se, DepType::Code),
            dep(ev, DepType::Code),
        ]
    } else {
        vec![dep(c, DepType::Code), dep(a, DepType::Code), dep(r1, DepType::Code)]
    };
    W { ctx, lock, cfg_type, as_lock, as_type, deps, accept_all_hash }
}

fn wa(lock_field: Vec<u8>) -> Bytes {
    WitnessArgs::new_builder().lock(Some(Bytes::from(lock_field)).pack()).build().as_bytes()
}

/// The message the lock verifies: sighash-all over the group's first witness (lock field zeroed but
/// for the mode) and the witnesses past the inputs, bound to the lock script hash. The group's
/// input is input 0 in every transaction here.
fn message(tx: &TransactionView, placeholder: &[u8], lock: &Script) -> [u8; 32] {
    let w0 = WitnessArgs::new_builder().lock(Some(Bytes::from(hashed_lock(placeholder))).pack()).build();
    let mut b = new_blake2b();
    let mut m = [0u8; 32];
    b.update(&tx.hash().raw_data());
    b.update(&(w0.as_bytes().len() as u64).to_le_bytes());
    b.update(&w0.as_bytes());
    for n in tx.inputs().len()..tx.witnesses().len() {
        let w = tx.witnesses().get(n).unwrap();
        b.update(&(w.raw_data().len() as u64).to_le_bytes());
        b.update(&w.raw_data());
    }
    b.finalize(&mut m);
    bind(m, lock)
}

/// A way to spend: a real signature by a key, or raw bytes.
enum Sig<'a> {
    Key(&'a Key),
    Raw(Vec<u8>),
}

type Out = (CellOutput, Vec<u8>);

impl W {
    fn cfg_cell(&mut self, data: Vec<u8>) -> OutPoint {
        let o = self.cfg_out(50000);
        self.ctx.create_cell(o, Bytes::from(data))
    }
    fn cfg_out(&self, cap: u64) -> CellOutput {
        CellOutput::new_builder().capacity(cap.pack()).lock(self.lock.clone()).type_(Some(self.cfg_type.clone()).pack()).build()
    }
    /// A cell with the account's type hash under another lock (a second "Config").
    fn dup_out_other_lock(&self, cap: u64) -> CellOutput {
        CellOutput::new_builder().capacity(cap.pack()).lock(self.as_lock.clone()).type_(Some(self.cfg_type.clone()).pack()).build()
    }
    fn plain_out(&self, cap: u64) -> CellOutput {
        CellOutput::new_builder().capacity(cap.pack()).lock(self.as_lock.clone()).build()
    }
    /// A cell under another type script (it can carry Config-looking data).
    fn typed_decoy_out(&self, cap: u64) -> CellOutput {
        CellOutput::new_builder().capacity(cap.pack()).lock(self.as_lock.clone()).type_(Some(self.as_type.clone()).pack()).build()
    }
    /// A cell of another lock the transaction spends to fund an extra output.
    fn funding(&mut self, cap: u64) -> OutPoint {
        let o = self.plain_out(cap);
        self.ctx.create_cell(o, Bytes::new())
    }
    fn live(&mut self, tx: &TransactionView, idx: usize) -> OutPoint {
        self.ctx.create_cell(tx.output(idx).unwrap(), tx.outputs_data().get(idx).unwrap().raw_data())
    }

    /// A recovery step: the Config Cell `in_op` is input 0 (with `since`), `extra_in` follow, the
    /// outputs are as given, and the lock field is signed over the real transaction.
    fn exec(
        &mut self,
        in_op: &OutPoint,
        since: u64,
        extra_in: &[OutPoint],
        outs: Vec<Out>,
        lf: &Lf,
    ) -> Result<(Cycle, TransactionView), Error> {
        let placeholder = lf.encode(None);
        let mut witnesses = vec![wa(placeholder.clone()).pack()];
        let mut b = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(in_op.clone()).since(since.pack()).build())
            .cell_deps(self.deps.clone());
        for op in extra_in {
            b = b.input(CellInput::new_builder().previous_output(op.clone()).build());
            witnesses.push(WitnessArgs::new_builder().build().as_bytes().pack());
        }
        for (o, d) in outs {
            b = b.output(o).output_data(Bytes::from(d).pack());
        }
        let tx = b.set_witnesses(witnesses.clone()).build();
        let msg = message(&tx, &placeholder, &self.lock);
        witnesses[0] = wa(lf.encode(Some(&msg))).pack();
        let tx = tx.as_advanced_builder().set_witnesses(witnesses).build();
        verify(&self.ctx, &tx).map(|c| (c, tx))
    }

    /// Guardian quorum (both guardians, one per library) proposes `root`.
    fn propose(&mut self, k: &Keys, in_op: &OutPoint, root: [u8; 32]) -> Result<(Cycle, TransactionView), Error> {
        let out = k.cfg(Some(root), &[k.owner.rec(0)]);
        let o = self.cfg_out(50000);
        self.exec(in_op, 0, &[], vec![(o, out)], &Lf::Sigs(1, vec![(0, &k.g0), (1, &k.g1)]))
    }

    /// Anyone finalizes the committed `new_auths` (no signature).
    fn finalize(&mut self, k: &Keys, pend_op: &OutPoint, since: u64, new_auths: &[Vec<u8>]) -> Result<(Cycle, TransactionView), Error> {
        let out = k.cfg(None, new_auths);
        let o = self.cfg_out(50000);
        self.exec(pend_op, since, &[], vec![(o, out)], &Lf::Finalize(region(new_auths)))
    }

    /// Spend 50000 of the account with `idx` signing (or raw bytes), the Config as a cell dep.
    fn spend(&mut self, cfg_op: &OutPoint, idx: u8, sig: Sig) -> Result<Cycle, Error> {
        let val_out = CellOutput::new_builder().capacity(50000u64.pack()).lock(self.lock.clone()).build();
        let val = self.ctx.create_cell(val_out, Bytes::new());
        let len = match &sig {
            Sig::Key(k) => k.sig_len(),
            Sig::Raw(r) => r.len(),
        };
        let placeholder = spend_witness(idx, &vec![0u8; len]);
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(val).build())
            .output(self.plain_out(49000))
            .output_data(Bytes::new().pack())
            .witness(wa(placeholder.clone()).pack())
            .cell_deps(self.deps.clone())
            .cell_dep(CellDep::new_builder().out_point(cfg_op.clone()).build())
            .build();
        let msg = message(&tx, &placeholder, &self.lock);
        let bytes = match sig {
            Sig::Key(k) => k.sign(&msg),
            Sig::Raw(r) => r,
        };
        let tx = tx.as_advanced_builder().set_witnesses(vec![wa(spend_witness(idx, &bytes)).pack()]).build();
        verify(&self.ctx, &tx)
    }
}

fn root_of(auths: &[Vec<u8>]) -> [u8; 32] {
    blake2b256(&region(auths))
}

// =====================================================================================
// (1) Finalize and the verifier libraries
// =====================================================================================

/// End to end: a guardian quorum proposes a root naming an accept-all verifier
/// library, waits the delay and finalizes. Propose is accepted (the root is a hash), Finalize is
/// refused with 37, and the account stays the owner's.
#[test]
fn foreign_library_finalize_refused_account_not_taken() {
    let mut w = world();
    let k = Keys::new();
    let cfg0 = w.cfg_cell(k.base());

    // Control for the fixture: a Config that names the accept-all library really does let any bytes
    // spend, so the refusal below is the lock, not a dead verifier.
    let accept_all_rec = auth_with_code(0, [0x44; 20], 0, &w.accept_all_hash);
    let accept_all_cfg = w.cfg_cell(k.cfg(None, &[accept_all_rec.clone()]));
    let r = w.spend(&accept_all_cfg, 0, Sig::Raw(vec![0u8; 65]));
    assert!(r.is_ok(), "control: the accept-all library accepts a garbage signature: {r:?}");
    // And the same garbage under the genuine library is refused.
    let r = w.spend(&cfg0, 0, Sig::Raw(vec![0u8; 65]));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "control: garbage under the genuine library: {r:?}");

    // A stranger cannot Propose (control for the quorum), the guardians can.
    let accept_all_auths = vec![accept_all_rec];
    let root = root_of(&accept_all_auths);
    let out = k.cfg(Some(root), &[k.owner.rec(0)]);
    let o = w.cfg_out(50000);
    let r = w.exec(&cfg0, 0, &[], vec![(o, out)], &Lf::Sigs(1, vec![(0, &k.stranger), (1, &k.g1)]));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "control: a stranger in the quorum: {r:?}");
    let (_, ptx) = w.propose(&k, &cfg0, root).expect("Propose of the foreign root is accepted: it is only a hash");
    let pend = w.live(&ptx, 0);

    // Control: before the delay the Finalize is refused for the timelock, as for any set.
    let r = w.finalize(&k, &pend, rel_block_since(DELAY - 1), &accept_all_auths);
    assert_eq!(code_of(&r), Some(TIMELOCK_NOT_MET), "control: early Finalize: {r:?}");

    // The attack: Finalize at the delay.
    let r = w.finalize(&k, &pend, rel_block_since(DELAY), &accept_all_auths);
    assert_eq!(code_of(&r), Some(UNKNOWN_AUTH_LIBRARY), "Finalize naming a foreign library: {r:?}");

    // The account is not taken: still pending with the owner's keys. The owner spends, a garbage
    // signature does not, even with the accept-all library deployed in the transaction.
    let r = w.spend(&pend, 0, Sig::Key(&k.owner));
    assert!(r.is_ok(), "the owner still spends: {r:?}");
    let r = w.spend(&pend, 0, Sig::Raw(vec![0u8; 65]));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "garbage signature after the refused Finalize: {r:?}");
}

/// A real key rotation still works: a new key under a library the input Config already uses, then
/// the new key spends and the old one no longer does.
#[test]
fn rotation_under_a_library_in_use_passes() {
    let mut w = world();
    let k = Keys::new();
    let new_key = Key::k1();
    let cfg0 = w.cfg_cell(k.base());
    let new_auths = vec![new_key.rec(0)];
    let (_, ptx) = w.propose(&k, &cfg0, root_of(&new_auths)).expect("propose the rotation");
    let pend = w.live(&ptx, 0);

    let r = w.finalize(&k, &pend, rel_block_since(DELAY - 1), &new_auths);
    assert_eq!(code_of(&r), Some(TIMELOCK_NOT_MET), "control: early Finalize: {r:?}");
    let (_, ftx) = w.finalize(&k, &pend, rel_block_since(DELAY), &new_auths).expect("rotation Finalize passes");
    let live = w.live(&ftx, 0);

    let r = w.spend(&live, 0, Sig::Key(&new_key));
    assert!(r.is_ok(), "the new key spends: {r:?}");
    let r = w.spend(&live, 0, Sig::Key(&k.owner));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "the old key no longer spends: {r:?}");
}

/// A library used only by a guardian counts as in use: a P-256 key can be committed as the daily
/// key when a guardian is already P-256, though no authenticator is. Control for the refusal
/// below it: with no record naming auth_libecc the same P-256 key is refused.
#[test]
fn library_used_by_a_guardian_counts() {
    let mut w = world();
    let k = Keys::new();
    let p256_new = Key::r1(21);
    let new_auths = vec![p256_new.rec(0)];
    let pend = w.cfg_cell(k.cfg(Some(root_of(&new_auths)), &[k.owner.rec(0)]));
    let (_, ftx) = w.finalize(&k, &pend, rel_block_since(DELAY), &new_auths).expect("P-256 key via the guardians' library");
    let live = w.live(&ftx, 0);
    let r = w.spend(&live, 0, Sig::Key(&p256_new));
    assert!(r.is_ok(), "the committed P-256 key spends: {r:?}");

    // Same shape, but the input Config now uses secp256k1 only.
    let guards_k1 = vec![k.g0.rec(0), Key::k1().rec(0)];
    let cfg_in = config(1, 1, 2, DELAY, Some(root_of(&new_auths)), &[k.owner.rec(0)], &guards_k1);
    let pend2 = w.cfg_cell(cfg_in);
    let out = config(1, 1, 2, DELAY, None, &new_auths, &guards_k1);
    let o = w.cfg_out(50000);
    let r = w.exec(&pend2, rel_block_since(DELAY), &[], vec![(o, out)], &Lf::Finalize(region(&new_auths)));
    assert_eq!(code_of(&r), Some(UNKNOWN_AUTH_LIBRARY), "P-256 key when no record uses auth_libecc: {r:?}");
}

/// One foreign record is enough to refuse the whole set, wherever it sits. Control: the same
/// shapes with every record under the library in use pass.
#[test]
fn mixed_set_is_refused() {
    let mut w = world();
    let k = Keys::new();
    let old_lib = |h: u8| auth(0, [h; 20], 0);
    let foreign = |lib: &[u8; 32]| auth_with_code(0, [0x44; 20], 0, lib);
    let accept_all = w.accept_all_hash;
    let undeployed = [0x77u8; 32];

    // Controls: two and three records under the library in use.
    for set in [vec![old_lib(0x11), old_lib(0x12)], vec![old_lib(0x11), old_lib(0x12), old_lib(0x13)]] {
        let pend = w.cfg_cell(k.cfg(Some(root_of(&set)), &[k.owner.rec(0)]));
        let r = w.finalize(&k, &pend, rel_block_since(DELAY), &set);
        assert!(r.is_ok(), "control set of {}: {r:?}", set.len());
    }

    for (name, lib) in [("accept-all library", accept_all), ("library nobody deployed", undeployed)] {
        let sets = [
            ("old then foreign", vec![old_lib(0x11), foreign(&lib)]),
            ("foreign then old", vec![foreign(&lib), old_lib(0x11)]),
            ("foreign last of three", vec![old_lib(0x11), old_lib(0x12), foreign(&lib)]),
            ("foreign alone", vec![foreign(&lib)]),
        ];
        for (shape, set) in sets {
            let pend = w.cfg_cell(k.cfg(Some(root_of(&set)), &[k.owner.rec(0)]));
            let r = w.finalize(&k, &pend, rel_block_since(DELAY), &set);
            assert_eq!(code_of(&r), Some(UNKNOWN_AUTH_LIBRARY), "{name}, {shape}: {r:?}");
        }
    }
}

/// The veto: with the foreign root pending, the owner's Cancel clears it, and nothing is left to
/// Finalize. Control: a stranger's Cancel is refused.
#[test]
fn owner_cancel_clears_the_foreign_root() {
    let mut w = world();
    let k = Keys::new();
    let cfg0 = w.cfg_cell(k.base());
    let accept_all_auths = vec![auth_with_code(0, [0x44; 20], 0, &w.accept_all_hash)];
    let (_, ptx) = w.propose(&k, &cfg0, root_of(&accept_all_auths)).expect("propose the foreign root");
    let pend = w.live(&ptx, 0);

    let clean = k.base();
    let o = w.cfg_out(50000);
    let r = w.exec(&pend, 0, &[], vec![(o, clean.clone())], &Lf::Sigs(2, vec![(0, &k.stranger)]));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "control: a stranger cannot cancel: {r:?}");

    let o = w.cfg_out(50000);
    let (_, ctx_) = w
        .exec(&pend, 0, &[], vec![(o, clean.clone())], &Lf::Sigs(2, vec![(0, &k.owner)]))
        .expect("the owner's Cancel clears the pending root");
    assert_eq!(ctx_.outputs_data().get(0).unwrap().raw_data().as_ref(), clean.as_slice());
    let cleared = w.live(&ctx_, 0);

    // Nothing pending any more: the same Finalize has nothing to apply.
    let r = w.finalize(&k, &cleared, rel_block_since(DELAY), &accept_all_auths);
    assert_eq!(code_of(&r), Some(PENDING_MISSING), "Finalize after Cancel: {r:?}");
}

// =====================================================================================
// (2) The rebuilt Config Cell is output 0
// =====================================================================================

#[derive(Clone, Copy, Debug)]
enum Step {
    Propose,
    Cancel,
    Finalize,
    ConfigEdit,
}

struct Case<'a> {
    step: Step,
    in_cfg: Vec<u8>,
    out_cfg: Vec<u8>,
    since: u64,
    lf: Lf<'a>,
}

fn case(step: Step, k: &Keys) -> Case<'_> {
    let new_set = vec![auth(0, [0x11; 20], 0)];
    let root = root_of(&new_set);
    let owner = [k.owner.rec(0)];
    match step {
        Step::Propose => Case {
            step,
            in_cfg: k.cfg(None, &owner),
            out_cfg: k.cfg(Some(root), &owner),
            since: 0,
            lf: Lf::Sigs(1, vec![(0, &k.g0), (1, &k.g1)]),
        },
        Step::Cancel => Case {
            step,
            in_cfg: k.cfg(Some(root), &owner),
            out_cfg: k.cfg(None, &owner),
            since: 0,
            lf: Lf::Sigs(2, vec![(0, &k.owner)]),
        },
        Step::Finalize => Case {
            step,
            in_cfg: k.cfg(Some(root), &owner),
            out_cfg: k.cfg(None, &new_set),
            since: rel_block_since(DELAY),
            lf: Lf::Finalize(region(&new_set)),
        },
        // lengthen the delay: an edit any account may make
        Step::ConfigEdit => Case {
            step,
            in_cfg: k.cfg(None, &owner),
            out_cfg: config(1, 1, 2, DELAY + 50, None, &owner, &k.guards()),
            since: 0,
            lf: Lf::Sigs(4, vec![(0, &k.owner)]),
        },
    }
}

/// For one step: the Config at output 0 passes (alone, and with another cell after it). With
/// `dups` false, a decoy at output 0 with the real Config at output 1 is refused with 29, whatever
/// the decoy is. With `dups` true, a second cell with the account's type hash is refused with 28,
/// in either order.
fn config_must_be_output_zero(step: Step, dups: bool) {
    let mut w = world();
    let k = Keys::new();
    let c = case(step, &k);
    let in_op = w.cfg_cell(c.in_cfg.clone());
    // what a signer would be shown instead of the committed Config
    let shown = config(1, 1, 2, DELAY, Some(blake2b256(b"shown")), &[k.owner.rec(0)], &k.guards());

    // Control 1: the Config alone at output 0.
    let outs = vec![(w.cfg_out(50000), c.out_cfg.clone())];
    let r = w.exec(&in_op, c.since, &[], outs, &c.lf);
    assert!(r.is_ok(), "{step:?} control, Config alone at output 0: {r:?}");

    // Control 2: the Config at output 0 and another cell after it, plain and typed.
    let fund = w.funding(20000);
    let outs = vec![(w.cfg_out(50000), c.out_cfg.clone()), (w.plain_out(20000), vec![])];
    let r = w.exec(&in_op, c.since, &[fund.clone()], outs, &c.lf);
    assert!(r.is_ok(), "{step:?} control, Config at 0 and a plain cell at 1: {r:?}");
    // v8: a typed cell beside the Config is refused (BadPayer), whatever it carries.
    let outs = vec![(w.cfg_out(50000), c.out_cfg.clone()), (w.typed_decoy_out(20000), shown.clone())];
    let r = w.exec(&in_op, c.since, &[fund.clone()], outs, &c.lf);
    assert_eq!(code_of(&r), Some(BAD_PAYER), "{step:?}, Config at 0 and a typed cell at 1: {r:?}");

    if dups {
        duplicate_config_cells(&mut w, &c, &in_op, &shown);
        return;
    }

    // The decoy: a plain cell at 0.
    let outs = vec![(w.plain_out(20000), vec![]), (w.cfg_out(50000), c.out_cfg.clone())];
    let r = w.exec(&in_op, c.since, &[fund.clone()], outs, &c.lf);
    assert_eq!(code_of(&r), Some(POLICY_VIOLATION), "{step:?}, plain decoy at output 0: {r:?}");

    // The decoy: a Config-looking cell of another type at 0, with the bytes the Config would have
    // and with another set.
    for (what, data) in [("same bytes", c.out_cfg.clone()), ("other set", shown.clone())] {
        let outs = vec![(w.typed_decoy_out(20000), data), (w.cfg_out(50000), c.out_cfg.clone())];
        let r = w.exec(&in_op, c.since, &[fund.clone()], outs, &c.lf);
        assert_eq!(code_of(&r), Some(POLICY_VIOLATION), "{step:?}, Config-looking decoy ({what}) of another type at output 0: {r:?}");
    }
}

/// A second cell with the account's type hash (TYPE_ID is not run by ckb-testtool, so only the
/// lock's own uniqueness rule stands between this and a second Config): 28 in either order, under
/// another lock or under the account's own.
fn duplicate_config_cells(w: &mut W, c: &Case, in_op: &OutPoint, shown: &[u8]) {
    let step = c.step;
    let shown = shown.to_vec();
    let fund2 = w.funding(50000);
    for name in ["under another lock", "under the account's lock"] {
        let dup = |w: &W| if name == "under another lock" { w.dup_out_other_lock(50000) } else { w.cfg_out(50000) };
        let outs = vec![(w.cfg_out(50000), c.out_cfg.clone()), (dup(&w), shown.clone())];
        let r = w.exec(in_op, c.since, &[fund2.clone()], outs, &c.lf);
        assert_eq!(code_of(&r), Some(NOT_ONE_IN_ONE_OUT), "{step:?}, duplicate {name} after the Config: {r:?}");
        let outs = vec![(dup(&w), shown.clone()), (w.cfg_out(50000), c.out_cfg.clone())];
        let r = w.exec(in_op, c.since, &[fund2.clone()], outs, &c.lf);
        assert_eq!(code_of(&r), Some(NOT_ONE_IN_ONE_OUT), "{step:?}, duplicate {name} before the Config: {r:?}");
    }
}

#[test]
fn propose_config_must_be_output_zero() {
    config_must_be_output_zero(Step::Propose, false);
}

#[test]
fn propose_second_cell_with_the_type_hash_is_refused() {
    config_must_be_output_zero(Step::Propose, true);
}

#[test]
fn cancel_config_must_be_output_zero() {
    config_must_be_output_zero(Step::Cancel, false);
}

#[test]
fn cancel_second_cell_with_the_type_hash_is_refused() {
    config_must_be_output_zero(Step::Cancel, true);
}

#[test]
fn finalize_config_must_be_output_zero() {
    config_must_be_output_zero(Step::Finalize, false);
}

#[test]
fn finalize_second_cell_with_the_type_hash_is_refused() {
    config_must_be_output_zero(Step::Finalize, true);
}

#[test]
fn config_edit_config_must_be_output_zero() {
    config_must_be_output_zero(Step::ConfigEdit, false);
}

#[test]
fn config_edit_second_cell_with_the_type_hash_is_refused() {
    config_must_be_output_zero(Step::ConfigEdit, true);
}

/// The decoy as a Propose with a hidden second key: output 0 shows a benign pending
/// root, output 1 commits another. With the Config at 0 the benign shape passes (control), with
/// the committed root at 1 it is refused.
#[test]
fn decoy_hides_the_committed_root() {
    let mut w = world();
    let k = Keys::new();
    let cfg0 = w.cfg_cell(k.base());
    let benign = vec![auth(0, [0x11; 20], 0)];
    let hidden = vec![auth(0, [0x11; 20], 0), auth(0, [0xAA; 20], 0)];
    let shown_cfg = k.cfg(Some(root_of(&benign)), &[k.owner.rec(0)]);
    let real_cfg = k.cfg(Some(root_of(&hidden)), &[k.owner.rec(0)]);
    let lf = Lf::Sigs(1, vec![(0, &k.g0), (1, &k.g1)]);
    let fund = w.funding(20000);

    // Control: the benign root at output 0, alone (a typed decoy after it is refused since v8).
    let outs = vec![(w.cfg_out(50000), shown_cfg.clone())];
    let r = w.exec(&cfg0, 0, &[], outs, &lf);
    assert!(r.is_ok(), "control, Config at 0: {r:?}");
    let outs = vec![(w.cfg_out(50000), shown_cfg.clone()), (w.typed_decoy_out(20000), real_cfg.clone())];
    let r = w.exec(&cfg0, 0, &[fund.clone()], outs, &lf);
    assert_eq!(code_of(&r), Some(BAD_PAYER), "a typed decoy after the Config: {r:?}");
    // The attack: benign-looking decoy at 0, hidden root in the real Config at 1.
    let outs = vec![(w.typed_decoy_out(20000), shown_cfg), (w.cfg_out(50000), real_cfg)];
    let r = w.exec(&cfg0, 0, &[fund], outs, &lf);
    assert_eq!(code_of(&r), Some(POLICY_VIOLATION), "decoy at 0, hidden root at 1: {r:?}");
}

// =====================================================================================
// v8: the payer rule, the Propose capacity rule, the OwnerLock refusal
// =====================================================================================

const CKB: u64 = 100_000_000;
const CFG: u64 = 400 * CKB; // a realistic Config Cell
const PAYER: u64 = 100 * CKB;
const MAX_FEE: u64 = 1_000_000; // MAX_RECOVERY_FEE in recovery.rs (0.01 CKB)
const CONFIG_CAPACITY_TAKEN: i8 = 35;
const UNSUPPORTED_ALGORITHM: i8 = 39;

impl W {
    fn cfg_cell_cap(&mut self, data: Vec<u8>, cap: u64) -> OutPoint {
        let o = self.cfg_out(cap);
        self.ctx.create_cell(o, Bytes::from(data))
    }
    fn payer_cell(&mut self, cap: u64) -> OutPoint {
        self.funding(cap)
    }
}

/// A guardians' Propose of `root` on a Config of `CFG`: the settings cell out with `cfg_out` CKB,
/// a payer cell of `PAYER` in, and the outputs after the Config as given.
fn propose_with(
    w: &mut W,
    k: &Keys,
    cfg_out: u64,
    payer_in: &[OutPoint],
    after: Vec<Out>,
) -> Result<(Cycle, TransactionView), Error> {
    let cfg0 = w.cfg_cell_cap(k.base(), CFG);
    let root = root_of(&[auth(0, [0x11; 20], 0)]);
    let mut outs = vec![(w.cfg_out(cfg_out), k.cfg(Some(root), &[k.owner.rec(0)]))];
    outs.extend(after);
    w.exec(&cfg0, 0, payer_in, outs, &Lf::Sigs(1, vec![(0, &k.g0), (1, &k.g1)]))
}

#[test]
fn v8_propose_is_paid_by_the_guardians_not_by_the_config() {
    let mut w = world();
    let k = Keys::new();
    // The guardians' shape: a payer cell in, returned under the same lock less the fee, the Config whole.
    let p = w.payer_cell(PAYER);
    let r = { let a = vec![(w.plain_out(PAYER - 100_000), vec![])]; propose_with(&mut w, &k, CFG, &[p], a) };
    assert!(r.is_ok(), "control, the guardians pay their own fee: {r:?}");
    // The old shape: the fee out of the Config Cell is refused for a Propose.
    let r = propose_with(&mut w, &k, CFG - 100_000, &[], vec![]);
    assert_eq!(code_of(&r), Some(CONFIG_CAPACITY_TAKEN), "a Propose that takes its fee from the Config: {r:?}");
    // Even one shannon.
    let r = propose_with(&mut w, &k, CFG - 1, &[], vec![]);
    assert_eq!(code_of(&r), Some(CONFIG_CAPACITY_TAKEN), "a Propose that takes one shannon from the Config: {r:?}");
}

/// Guardians re-propose while one is pending; if each step took its fee from the Config Cell, the
/// owner's Cancel could no longer be paid. Every Propose leaves the Config whole,
/// so after many of them the owner's Cancel, paid from the Config's spare, still lands.
#[test]
fn v8_chained_proposals_cannot_drain_the_cancel() {
    let mut w = world();
    let k = Keys::new();
    let mut cur = w.cfg_cell_cap(k.base(), CFG);
    let mut last = None;
    for n in 0..40u8 {
        let root = root_of(&[auth(0, [n; 20], 0)]);
        let p = w.payer_cell(PAYER);
        let outs = vec![(w.cfg_out(CFG), k.cfg(Some(root), &[k.owner.rec(0)])), (w.plain_out(PAYER - 100_000), vec![])];
        let (_, tx) = w.exec(&cur, 0, &[p], outs, &Lf::Sigs(1, vec![(0, &k.g0), (1, &k.g1)])).unwrap_or_else(|e| panic!("proposal {n}: {e}"));
        let cap_now: u64 = tx.output(0).unwrap().capacity().unpack();
        assert_eq!(cap_now, CFG, "the Config keeps its capacity at proposal {n}");
        cur = w.live(&tx, 0);
        last = Some(tx);
    }
    assert!(last.is_some());
    // The drain itself: another proposal over the pending one that takes its fee from the Config
    // Cell is refused at every step, so the loop cannot start.
    let root = root_of(&[auth(0, [0xEE; 20], 0)]);
    let outs = vec![(w.cfg_out(CFG - 100_000), k.cfg(Some(root), &[k.owner.rec(0)]))];
    let r = w.exec(&cur, 0, &[], outs, &Lf::Sigs(1, vec![(0, &k.g0), (1, &k.g1)]));
    assert_eq!(code_of(&r), Some(CONFIG_CAPACITY_TAKEN), "a proposal that bleeds the Config: {r:?}");
    // The owner's Cancel, paid by the Config Cell alone (what the wallet builds), still passes.
    let calm = k.base();
    let o = w.cfg_out(CFG - 100_000);
    let r = w.exec(&cur, 0, &[], vec![(o, calm.clone())], &Lf::Sigs(2, vec![(0, &k.owner)]));
    assert!(r.is_ok(), "the owner's Cancel after 40 proposals: {r:?}");
}

#[test]
fn v8_the_payer_cell_is_one_plain_cell_returned_under_its_lock() {
    let mut w = world();
    let k = Keys::new();
    let ok_after = |w: &W| vec![(w.plain_out(PAYER - 100_000), vec![])];
    // Control.
    let p = w.payer_cell(PAYER);
    let a = ok_after(&w);
    assert!(propose_with(&mut w, &k, CFG, &[p], a).is_ok(), "control");

    // A typed output beside the Config: a mint, a token, anything with a type.
    let p = w.payer_cell(PAYER);
    let r = { let a = vec![(w.typed_decoy_out(PAYER - 100_000), vec![])]; propose_with(&mut w, &k, CFG, &[p], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "typed payer output: {r:?}");
    // Data on the payer's output.
    let p = w.payer_cell(PAYER);
    let r = { let a = vec![(w.plain_out(PAYER - 100_000), vec![1])]; propose_with(&mut w, &k, CFG, &[p], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "payer output with data: {r:?}");
    // The payer's CKB redirected to another lock.
    let p = w.payer_cell(PAYER);
    let other = CellOutput::new_builder().capacity((PAYER - 100_000).pack()).lock(w.lock.clone().as_builder().args(Bytes::from(vec![7u8; 32]).pack()).build()).build();
    let r = propose_with(&mut w, &k, CFG, &[p], vec![(other, vec![])]);
    assert_eq!(code_of(&r), Some(BAD_PAYER), "payer output under another lock: {r:?}");
    // The payer's cell taken as fee: an input with no output beside the Config.
    let p = w.payer_cell(PAYER);
    let r = propose_with(&mut w, &k, CFG, &[p], vec![]);
    assert_eq!(code_of(&r), Some(BAD_PAYER), "a cell burned as fee: {r:?}");
    // An output with no input to pay for it.
    let r = { let a = vec![(w.plain_out(PAYER), vec![])]; propose_with(&mut w, &k, CFG, &[], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "an output out of nothing: {r:?}");
    // Two payer cells.
    let (p1, p2) = (w.payer_cell(PAYER), w.payer_cell(PAYER));
    let r = { let a = vec![(w.plain_out(2 * PAYER - 100_000), vec![])]; propose_with(&mut w, &k, CFG, &[p1, p2], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "two payer cells: {r:?}");
    // Two outputs after the Config.
    let p = w.payer_cell(PAYER);
    let r = { let a = vec![(w.plain_out(PAYER / 2), vec![]), (w.plain_out(PAYER / 2 - 100_000), vec![])]; propose_with(&mut w, &k, CFG, &[p], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "two outputs after the Config: {r:?}");
    // A typed input.
    let typed_in = {
        let o = w.typed_decoy_out(PAYER);
        w.ctx.create_cell(o, Bytes::new())
    };
    let r = { let a = vec![(w.plain_out(PAYER - 100_000), vec![])]; propose_with(&mut w, &k, CFG, &[typed_in], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "a typed input: {r:?}");
    // A payer cell taken for more than the fee: the shortfall bound.
    let p = w.payer_cell(PAYER);
    let r = { let a = vec![(w.plain_out(PAYER - MAX_FEE - 1), vec![])]; propose_with(&mut w, &k, CFG, &[p], a) };
    assert_eq!(code_of(&r), Some(BAD_PAYER), "a payer shortfall one shannon over the fee bound: {r:?}");
    // At the bound it passes.
    let p = w.payer_cell(PAYER);
    let r = { let a = vec![(w.plain_out(PAYER - MAX_FEE), vec![])]; propose_with(&mut w, &k, CFG, &[p], a) };
    assert!(r.is_ok(), "a payer shortfall exactly the fee bound: {r:?}");
}

/// The whole fee of a step, the Config's share and the payer's, stays within the bound: a Finalize
/// (no signature) may take the fee from both, but not more than 0.01 CKB between them.
#[test]
fn v8_the_whole_fee_of_a_step_stays_within_the_bound() {
    let mut w = world();
    let k = Keys::new();
    let owner = [k.owner.rec(0)];
    let new_set = vec![auth(0, [0x11; 20], 0)];
    let pend = k.cfg(Some(root_of(&new_set)), &owner);
    let run = |w: &mut W, cfg_fee: u64, payer_fee: u64| {
        let cfg0 = w.cfg_cell_cap(pend.clone(), CFG);
        let p = w.payer_cell(PAYER);
        let outs = vec![(w.cfg_out(CFG - cfg_fee), k.cfg(None, &new_set)), (w.plain_out(PAYER - payer_fee), vec![])];
        w.exec(&cfg0, rel_block_since(DELAY), &[p], outs, &Lf::Finalize(region(&new_set)))
    };
    let r = run(&mut w, MAX_FEE / 2, MAX_FEE / 2);
    assert!(r.is_ok(), "half and half, exactly the bound: {r:?}");
    let r = run(&mut w, MAX_FEE / 2, MAX_FEE / 2 + 1);
    assert_eq!(code_of(&r), Some(CONFIG_CAPACITY_TAKEN), "one shannon over the bound between them: {r:?}");
    let r = run(&mut w, MAX_FEE, MAX_FEE);
    assert_eq!(code_of(&r), Some(CONFIG_CAPACITY_TAKEN), "each at its own bound, twice the bound together: {r:?}");
}

/// ckb-auth's OwnerLock (0xFC) passes with no signature when an input's lock hash starts with the
/// record's 20 bytes. A record naming it is refused when written (Finalize, ConfigEdit) and as a
/// verifier (a spend by an account that already lists one).
#[test]
fn v8_owner_lock_records_are_refused() {
    let mut w = world();
    let k = Keys::new();
    let owner = [k.owner.rec(0)];
    let self_hash: [u8; 32] = w.lock.calc_script_hash().unpack();
    let owner_lock_rec = auth(0xFC, self_hash[..20].try_into().unwrap(), 0);

    // Finalize committing it, through the library the account already uses.
    let new_set = vec![owner_lock_rec.clone()];
    let pend = k.cfg(Some(root_of(&new_set)), &owner);
    let cfg0 = w.cfg_cell_cap(pend, CFG);
    let r = w.exec(&cfg0, rel_block_since(DELAY), &[], vec![(w.cfg_out(CFG - 100_000), k.cfg(None, &new_set))], &Lf::Finalize(region(&new_set)));
    assert_eq!(code_of(&r), Some(UNSUPPORTED_ALGORITHM), "Finalize committing an OwnerLock record: {r:?}");
    // Control: the same Finalize with a real key record passes.
    let ok_set = vec![auth(0, [0x11; 20], 0)];
    let pend = k.cfg(Some(root_of(&ok_set)), &owner);
    let cfg0 = w.cfg_cell_cap(pend, CFG);
    let r = w.exec(&cfg0, rel_block_since(DELAY), &[], vec![(w.cfg_out(CFG - 100_000), k.cfg(None, &ok_set))], &Lf::Finalize(region(&ok_set)));
    assert!(r.is_ok(), "control: Finalize with an ordinary record: {r:?}");

    // ConfigEdit naming it as a guardian.
    let base = k.base();
    let cfg0 = w.cfg_cell_cap(base, CFG);
    let guards = vec![k.g0.rec(0), owner_lock_rec.clone()];
    let out = config(1, 1, 2, DELAY, None, &owner, &guards);
    let r = w.exec(&cfg0, 0, &[], vec![(w.cfg_out(CFG - 100_000), out)], &Lf::Sigs(4, vec![(0, &k.owner)]));
    assert_eq!(code_of(&r), Some(UNSUPPORTED_ALGORITHM), "ConfigEdit writing an OwnerLock guardian: {r:?}");

    // An account that already lists one: a spend with an empty signature, the account's own cell as
    // the input whose lock hash the record names, is refused as a verifier.
    let cfg = k.cfg(None, &[owner_lock_rec]);
    let cfg_op = w.cfg_cell_cap(cfg, CFG);
    let r = w.spend(&cfg_op, 0, Sig::Raw(vec![]));
    assert_eq!(code_of(&r), Some(UNSUPPORTED_ALGORITHM), "spend through an OwnerLock record: {r:?}");
    // Control: an ordinary key spends.
    let cfg = k.cfg(None, &[k.owner.rec(0)]);
    let cfg_op = w.cfg_cell_cap(cfg, CFG);
    let r = w.spend(&cfg_op, 0, Sig::Key(&k.owner));
    assert!(r.is_ok(), "control: an ordinary key spends: {r:?}");
}

/// The owner's Cancel can be paid by a cell of another lock (the wallet need not hold spare CKB in
/// the Config Cell), under the same payer rule.
#[test]
fn v8_the_owner_can_pay_a_cancel_from_another_lock() {
    let mut w = world();
    let k = Keys::new();
    let owner = [k.owner.rec(0)];
    let pend = k.cfg(Some(root_of(&[auth(0, [0x11; 20], 0)])), &owner);
    let cfg0 = w.cfg_cell_cap(pend, CFG);
    let p = w.payer_cell(PAYER);
    let outs = vec![(w.cfg_out(CFG), k.cfg(None, &owner)), (w.plain_out(PAYER - 100_000), vec![])];
    let r = w.exec(&cfg0, 0, &[p], outs, &Lf::Sigs(2, vec![(0, &k.owner)]));
    assert!(r.is_ok(), "a Cancel paid from another lock, the Config whole: {r:?}");
}

// =====================================================================================
// v9: a Finalize or a ConfigEdit writes only a record the lock can verify with. A record with an
// algorithm id no library verifies never signs: a dead key or guardian. Each row below is
// refused.
// =====================================================================================

/// A record of `algo` under `lib`, with a hash nobody's key has.
fn rec_of(algo: u8, lib: &[u8; 32]) -> Vec<u8> {
    auth_with_code(algo, [0x5a; 20], 0, lib)
}

/// Finalize of `new_set` on an account that uses both libraries (the owner under `auth`, a second
/// key under `auth_libecc`), so the library rule passes and only the algorithm decides.
fn finalize_writing(w: &mut W, k: &Keys, new_set: &[Vec<u8>]) -> Result<(Cycle, TransactionView), Error> {
    let both = [k.owner.rec(0), Key::r1(21).rec(0)];
    let pend = k.cfg(Some(root_of(new_set)), &both);
    let cfg0 = w.cfg_cell_cap(pend, CFG);
    w.exec(&cfg0, rel_block_since(DELAY), &[], vec![(w.cfg_out(CFG - 100_000), k.cfg(None, new_set))], &Lf::Finalize(region(new_set)))
}

/// ConfigEdit by the owner writing `guards` (the account's guardians already use both libraries).
fn config_edit_writing(w: &mut W, k: &Keys, guards: &[Vec<u8>]) -> Result<(Cycle, TransactionView), Error> {
    let owner = [k.owner.rec(0)];
    let cfg0 = w.cfg_cell_cap(k.base(), CFG);
    let out = config(1, 1, 1, DELAY, None, &owner, guards);
    w.exec(&cfg0, 0, &[], vec![(w.cfg_out(CFG - 100_000), out)], &Lf::Sigs(4, vec![(0, &k.owner)]))
}

/// What may not be written: an id ckb-auth does not define (0xFD, 0xFF, 16, 18, 0xFB), OwnerLock,
/// an id auth_libecc does not verify under auth_libecc (0, 1, 14), a P-256 id or the passkey under
/// another library (15, 17, 0xFE under `auth`).
const NOT_WRITABLE: [(u8, bool); 16] = [
    (0xFD, true), (0xFF, true), (16, true), (18, true), (0xFB, true), (0xFC, true), (0, true), (1, true), (14, true),
    (0xFD, false), (0xFF, false), (16, false), (0xFC, false), (15, false), (17, false), (0xFE, false),
];
/// What may: the three P-256 forms under auth_libecc, ckb-auth's other ids under another library.
const WRITABLE: [(u8, bool); 6] = [(0xFE, true), (15, true), (17, true), (0, false), (1, false), (14, false)];

fn lib(libecc: bool) -> [u8; 32] {
    if libecc {
        R1_DATA_HASH
    } else {
        AUTH_DATA_HASH
    }
}

#[test]
fn v9_finalize_writes_only_records_the_lock_can_verify_with() {
    let mut w = world();
    let k = Keys::new();
    for (algo, libecc) in NOT_WRITABLE {
        let set = vec![k.owner.rec(0), rec_of(algo, &lib(libecc))];
        let r = finalize_writing(&mut w, &k, &set);
        assert_eq!(code_of(&r), Some(UNSUPPORTED_ALGORITHM), "Finalize writing algo {algo:#x} under libecc={libecc}: {r:?}");
    }
    for (algo, libecc) in WRITABLE {
        let set = vec![k.owner.rec(0), rec_of(algo, &lib(libecc))];
        let r = finalize_writing(&mut w, &k, &set);
        assert!(r.is_ok(), "control: Finalize writing algo {algo:#x} under libecc={libecc}: {r:?}");
    }
}

#[test]
fn v9_config_edit_writes_only_guardians_the_lock_can_verify_with() {
    let mut w = world();
    let k = Keys::new();
    for (algo, libecc) in NOT_WRITABLE {
        let guards = vec![k.g0.rec(0), rec_of(algo, &lib(libecc))];
        let r = config_edit_writing(&mut w, &k, &guards);
        assert_eq!(code_of(&r), Some(UNSUPPORTED_ALGORITHM), "ConfigEdit writing guardian algo {algo:#x} under libecc={libecc}: {r:?}");
    }
    for (algo, libecc) in WRITABLE {
        let guards = vec![k.g0.rec(0), rec_of(algo, &lib(libecc))];
        let r = config_edit_writing(&mut w, &k, &guards);
        assert!(r.is_ok(), "control: ConfigEdit writing guardian algo {algo:#x} under libecc={libecc}: {r:?}");
    }
}

/// A record written before v9 (or at creation, where no lock runs) is read as before: an account
/// holding one still spends with its other key, and the record itself signs nothing (26).
#[test]
fn v9_records_already_held_are_read_as_before() {
    let mut w = world();
    let k = Keys::new();
    let cfg = k.cfg(None, &[k.owner.rec(0), rec_of(0xFD, &R1_DATA_HASH)]);
    let cfg_op = w.cfg_cell_cap(cfg, CFG);
    let r = w.spend(&cfg_op, 0, Sig::Key(&k.owner));
    assert!(r.is_ok(), "the account's own key still spends beside a held 0xFD record: {r:?}");
    let r = w.spend(&cfg_op, 1, Sig::Key(&Key::r1(22)));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "the held 0xFD record signs nothing: {r:?}");
    // 16 reaches no TryFrom in ckb-auth-rs: refused by the lock before the library, same code.
    let cfg = k.cfg(None, &[k.owner.rec(0), rec_of(16, &R1_DATA_HASH)]);
    let cfg_op = w.cfg_cell_cap(cfg, CFG);
    let r = w.spend(&cfg_op, 1, Sig::Key(&Key::r1(22)));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "a held algo-16 record signs nothing: {r:?}");
}

/// Every path the wallet takes, with only what the mainnet deploy ships as deps (the lock and
/// auth_libecc; no secp256k1_data, lock v9): a raw P-256 spend, a capped spend, the guardians'
/// Propose paid by their payer, the owner's Cancel, a Finalize and the new key's spend, a ConfigEdit
/// adding a guardian. The passkey paths (starter and guarded, any quorum) run the same way in
/// starter.rs and heap_limits.rs. This test fails if a path needs a library the deploy lacks; the
/// controls show the deps gate it: a secp256k1 key under `auth` is refused with these deps (26), and
/// the raw P-256 spend passes only with auth_libecc among them.
#[test]
fn v9_every_wallet_path_runs_with_the_deploy_set_alone() {
    let mut w = world_with(false);
    let (owner, capped, g0, g1, newk, newg) = (Key::r1(31), Key::r1(32), Key::r1(33), Key::r1(34), Key::r1(35), Key::r1(36));
    let cfg = |pend: Option<[u8; 32]>, auths: &[Vec<u8>], guards: &[Vec<u8>]| config(1, 1, 2, DELAY, pend, auths, guards);
    let auths = vec![owner.rec(0), capped.rec(40_000)];
    let guards = vec![g0.rec(0), g1.rec(0)];

    // spends
    let c = w.cfg_cell_cap(cfg(None, &auths, &guards), CFG);
    let r = w.spend(&c, 0, Sig::Key(&owner));
    assert!(r.is_ok(), "owner spend: {r:?}");
    let r = w.spend(&c, 1, Sig::Key(&capped));
    assert_eq!(code_of(&r), Some(27), "capped key over its cap is refused for the cap, not for a missing library: {r:?}");
    let c2 = w.cfg_cell_cap(cfg(None, &[owner.rec(0), capped.rec(60_000)], &guards), CFG);
    let r = w.spend(&c2, 1, Sig::Key(&capped));
    assert!(r.is_ok(), "capped spend within the cap: {r:?}");

    // Propose by both guardians, paid by their payer cell
    let new_set = vec![newk.rec(0)];
    let root = root_of(&new_set);
    let c = w.cfg_cell_cap(cfg(None, &auths, &guards), CFG);
    let p = w.payer_cell(PAYER);
    let outs = vec![(w.cfg_out(CFG), cfg(Some(root), &auths, &guards)), (w.plain_out(PAYER - 100_000), vec![])];
    let r = w.exec(&c, 0, &[p], outs, &Lf::Sigs(1, vec![(0, &g0), (1, &g1)]));
    assert!(r.is_ok(), "Propose: {r:?}");
    let pend = w.live(&r.unwrap().1, 0);

    // the owner's Cancel of it
    let r = w.exec(&pend, 0, &[], vec![(w.cfg_out(CFG - 100_000), cfg(None, &auths, &guards))], &Lf::Sigs(2, vec![(0, &owner)]));
    assert!(r.is_ok(), "Cancel: {r:?}");

    // Finalize after the delay, then the new key spends
    let r = w.exec(&pend, rel_block_since(DELAY), &[], vec![(w.cfg_out(CFG - 100_000), cfg(None, &new_set, &guards))], &Lf::Finalize(region(&new_set)));
    assert!(r.is_ok(), "Finalize: {r:?}");
    let fin = w.live(&r.unwrap().1, 0);
    let r = w.spend(&fin, 0, Sig::Key(&newk));
    assert!(r.is_ok(), "the new key spends: {r:?}");

    // ConfigEdit by the owner adding a guardian
    let c = w.cfg_cell_cap(cfg(None, &auths, &guards), CFG);
    let more = vec![g0.rec(0), g1.rec(0), newg.rec(0)];
    let r = w.exec(&c, 0, &[], vec![(w.cfg_out(CFG - 100_000), cfg(None, &auths, &more))], &Lf::Sigs(4, vec![(0, &owner)]));
    assert!(r.is_ok(), "ConfigEdit: {r:?}");

    // controls: the deps decide what loads
    let k1 = Key::k1();
    let c = w.cfg_cell_cap(cfg(None, &[k1.rec(0)], &guards), CFG);
    let r = w.spend(&c, 0, Sig::Key(&k1));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "a secp256k1 key under `auth`, absent from the deploy set: {r:?}");
    let mut bare = world_with(false);
    bare.deps.truncate(2); // the lock and always-success, no auth_libecc
    let c = bare.cfg_cell_cap(cfg(None, &auths, &guards), CFG);
    let r = bare.spend(&c, 0, Sig::Key(&owner));
    assert_eq!(code_of(&r), Some(AUTH_FAILED), "the same spend without auth_libecc: {r:?}");
}
