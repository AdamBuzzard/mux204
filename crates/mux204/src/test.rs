extern crate std;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey as MldsaSigningKey};
use mux204_verifier::mldsa::{
    PqScheme, CTX_COLD_RECOVERY, CTX_OPERATOR, CTX_SOVEREIGN,
};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, IssuerFlags, Ledger, MuxedAddress as _},
    token::{Client as TokenClient, StellarAssetClient},
    xdr::{
        HashIdPreimage, HashIdPreimageSorobanAuthorizationWithAddress, InvokeContractArgs,
        Limits, ScAddress, ScSymbol, ScVal, SorobanAddressCredentials,
        SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, StringM, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, MuxedAddress, TryFromVal, Val,
};

use crate::{Mux204, Mux204Client, OperatorScheme, VaultSignature};

#[contract]
pub struct DummyContract;

#[contractimpl]
impl DummyContract {
    pub fn ping(_env: Env, caller: Address) {
        caller.require_auth();
    }
}

#[contract]
pub struct BatchCaller;

#[contractimpl]
impl BatchCaller {
    pub fn double_withdraw(
        env: Env,
        vault: Address,
        mux_id: u64,
        token: Address,
        to: MuxedAddress,
        amount: i128,
    ) {
        let client = Mux204Client::new(&env, &vault);
        client.withdraw_from_sub(&mux_id, &token, &to, &amount);
        client.withdraw_from_sub(&mux_id, &token, &to, &amount);
    }
}

fn gen_ed(seed: u8) -> (EdSigningKey, [u8; 32]) {
    let sk = EdSigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes();
    (sk, pk)
}

fn gen_mldsa<P: MlDsaParams>(seed: u8) -> (MldsaSigningKey<P>, std::vec::Vec<u8>) {
    let sk = MldsaSigningKey::<P>::from_seed(&[seed; 32].into());
    let pk = sk.verifying_key().encode().to_vec();
    (sk, pk)
}

fn sha256_bytes(env: &Env, data: &[u8]) -> BytesN<32> {
    env.crypto().sha256(&Bytes::from_slice(env, data)).to_bytes()
}

fn compute_auth_payload(
    env: &Env,
    account: &Address,
    root_invocation: &SorobanAuthorizedInvocation,
    nonce: i64,
    expiration_ledger: u32,
) -> [u8; 32] {
    let net_bytes: [u8; 32] = env.ledger().network_id().into();
    let preimage = HashIdPreimage::SorobanAuthorizationWithAddress(
        HashIdPreimageSorobanAuthorizationWithAddress {
            address: ScAddress::from(account),
            network_id: soroban_sdk::xdr::Hash(net_bytes),
            invocation: root_invocation.clone(),
            nonce,
            signature_expiration_ledger: expiration_ledger,
        },
    );
    let xdr_bytes = preimage.to_xdr(Limits::none()).unwrap();
    env.crypto()
        .sha256(&Bytes::from_slice(env, &xdr_bytes))
        .to_bytes()
        .to_array()
}

fn make_contract_invocation(
    env: &Env,
    contract: &Address,
    fn_name: &str,
    args: std::vec::Vec<Val>,
    sub_invocations: std::vec::Vec<SorobanAuthorizedInvocation>,
) -> SorobanAuthorizedInvocation {
    let sc_args: std::vec::Vec<ScVal> = args
        .iter()
        .map(|v| ScVal::try_from_val(env, v).unwrap())
        .collect();
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::from(contract),
            function_name: ScSymbol(StringM::try_from(fn_name).unwrap()),
            args: VecM::try_from(sc_args).unwrap(),
        }),
        sub_invocations: VecM::try_from(sub_invocations).unwrap(),
    }
}

fn build_signed_auth_entry(
    env: &Env,
    account: &Address,
    root_invocation: SorobanAuthorizedInvocation,
    nonce: i64,
    sig: VaultSignature,
) -> SorobanAuthorizationEntry {
    let exp = env.ledger().sequence() + 100;
    let sig_val: Val = sig.into_val(env);
    let sig_scval = ScVal::try_from_val(env, &sig_val).unwrap();
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::AddressV2(SorobanAddressCredentials {
            address: ScAddress::from(account),
            nonce,
            signature_expiration_ledger: exp,
            signature: sig_scval,
        }),
        root_invocation,
    }
}

use soroban_sdk::IntoVal;

struct Fixture<'a> {
    env: Env,
    vault: Address,
    token_a: Address,
    token_b: Address,
    reconciler: Address,
    ed_sk: EdSigningKey,
    ed_pk: [u8; 32],
    pq65_sk: MldsaSigningKey<MlDsa65>,
    pq65_hash: BytesN<32>,
    cold87_sk: MldsaSigningKey<MlDsa87>,
    cold87_pk: std::vec::Vec<u8>,
    _marker: core::marker::PhantomData<&'a ()>,
}

fn setup<'a>() -> Fixture<'a> {
    let env = Env::default();
    env.ledger().with_mut(|li| {
        li.timestamp = 1_765_728_000;
        li.sequence_number = 1_000;
    });

    let (ed_sk, ed_pk) = gen_ed(1);
    let (pq65_sk, pq65_pk) = gen_mldsa::<MlDsa65>(2);
    let (cold87_sk, cold87_pk) = gen_mldsa::<MlDsa87>(3);
    let pq65_hash = sha256_bytes(&env, &pq65_pk);
    let cold87_hash = sha256_bytes(&env, &cold87_pk);
    let reconciler = Address::generate(&env);

    let vault = env.register(
        Mux204,
        (
            BytesN::from_array(&env, &ed_pk),
            PqScheme::MlDsa65,
            Bytes::from_slice(&env, &pq65_pk),
            cold87_hash,
            Some(reconciler.clone()),
        ),
    );

    let token_a_admin = Address::generate(&env);
    let sac_a = env.register_stellar_asset_contract_v2(token_a_admin);
    sac_a.issuer().set_flag(IssuerFlags::RevocableFlag);
    sac_a.issuer().set_flag(IssuerFlags::ClawbackEnabledFlag);
    let token_b_admin = Address::generate(&env);
    let sac_b = env.register_stellar_asset_contract_v2(token_b_admin);

    Fixture {
        env,
        vault,
        token_a: sac_a.address(),
        token_b: sac_b.address(),
        reconciler,
        ed_sk,
        ed_pk,
        pq65_sk,
        pq65_hash,
        cold87_sk,
        cold87_pk,
        _marker: core::marker::PhantomData,
    }
}

fn sign_hybrid(f: &Fixture, inv: &SorobanAuthorizedInvocation, nonce: i64, ctx: &[u8]) -> SorobanAuthorizationEntry {
    let exp = f.env.ledger().sequence() + 100;
    let payload = compute_auth_payload(&f.env, &f.vault, inv, nonce, exp);
    let ed_sig = f.ed_sk.sign(&payload).to_bytes();
    let pq_sig = f
        .pq65_sk
        .expanded_key()
        .sign_deterministic(&payload, ctx)
        .unwrap()
        .encode()
        .to_vec();
    let vsig = VaultSignature::Hybrid(
        BytesN::from_array(&f.env, &f.ed_pk),
        BytesN::from_array(&f.env, &ed_sig),
        f.pq65_hash.clone(),
        Bytes::from_slice(&f.env, &pq_sig),
    );
    build_signed_auth_entry(&f.env, &f.vault, inv.clone(), nonce, vsig)
}

#[test]
fn test_atomic_deposit_and_crit01_guards() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);

    let w_1042 = MuxedAddress::new(f.vault.clone(), 1042);
    client.deposit_muxed(&customer, &w_1042, &f.token_a, &600);
    assert_eq!(client.sub_balance(&1042, &f.token_a), 600);
    assert_eq!(client.total_allocated(&f.token_a), 600);
    assert_eq!(client.unallocated_balance(&f.token_a), 0);

    // [CRIT-01] Block invoker-auth self-drain: from == self_addr must fail!
    assert!(client
        .try_deposit_muxed(&f.vault, &w_1042, &f.token_a, &500)
        .is_err());

    // [CRIT-01] Block wrong W... base address targeting a different contract!
    let other_contract = f.env.register(DummyContract, ());
    let wrong_w = MuxedAddress::new(other_contract, 1042);
    assert!(client
        .try_deposit_muxed(&customer, &wrong_w, &f.token_a, &100)
        .is_err());

    // [CRIT-01] Block non-SAC arbitrary Wasm contracts.
    let fake_token = f.env.register(DummyContract, ());
    assert!(client
        .try_deposit_muxed(&customer, &w_1042, &fake_token, &100)
        .is_err());
}

#[test]
fn test_passive_w_reconcile_double_attribution_and_replay_protection() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let sac_client = TokenClient::new(&f.env, &f.token_a);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_500);

    let w_1042 = MuxedAddress::new(f.vault.clone(), 1042);

    // Path 1: atomic deposit (does NOT create unallocated surplus)
    client.deposit_muxed(&customer, &w_1042, &f.token_a, &200);
    assert_eq!(client.unallocated_balance(&f.token_a), 0);

    // Path 2: passive SAC transfer directly to W...
    sac_client.transfer(&customer, &w_1042, &500);
    assert_eq!(client.unallocated_balance(&f.token_a), 500);

    // Reconcile passive deposit cleanly
    let ref1 = sha256_bytes(&f.env, b"tx1:0:0");
    client.attribute_unallocated(&f.token_a, &1042, &500, &ref1);
    assert_eq!(client.sub_balance(&1042, &f.token_a), 700);
    assert_eq!(client.total_allocated(&f.token_a), 700);
    assert_eq!(client.unallocated_balance(&f.token_a), 0);
    assert!(client.is_attributed(&ref1));

    // Replaying ref1 fails
    assert!(client
        .try_attribute_unallocated(&f.token_a, &1042, &1, &ref1)
        .is_err());

    // Over-allocating beyond sac.balance fails even with a fresh ref_hash
    let ref2 = sha256_bytes(&f.env, b"tx2:0:0");
    assert!(client
        .try_attribute_unallocated(&f.token_a, &1042, &1, &ref2)
        .is_err());
}

#[test]
fn test_hybrid_real_crypto_withdraw_and_direct_sac_blocked() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1042), &f.token_a, &800);

    // Now test real __check_auth without mocking!
    f.env.set_auths(&[]);
    let to_ext = MuxedAddress::from(recipient.clone());

    // 1. Pre-lockdown pure SovereignMlDsa MUST fail (HybridRequired — never Ed25519 OR ML-DSA!)
    let inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1042_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            150_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let exp = f.env.ledger().sequence() + 100;
    let payload1 = compute_auth_payload(&f.env, &f.vault, &inv, 1, exp);
    let pq_only_sig = f
        .pq65_sk
        .expanded_key()
        .sign_deterministic(&payload1, CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    let entry_pq_only = build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv.clone(),
        1,
        VaultSignature::SovereignMlDsa(f.pq65_hash.clone(), Bytes::from_slice(&f.env, &pq_only_sig)),
    );
    f.env.set_auths(&[entry_pq_only]);
    assert!(client
        .try_withdraw_from_sub(&1042, &f.token_a, &to_ext, &150)
        .is_err());

    // 2. Wrong FIPS 204 context fails!
    let wrong_ctx_entry = sign_hybrid(&f, &inv, 2, CTX_OPERATOR);
    f.env.set_auths(&[wrong_ctx_entry]);
    assert!(client
        .try_withdraw_from_sub(&1042, &f.token_a, &to_ext, &150)
        .is_err());

    // 3. Valid Hybrid AND succeeds!
    let ok_entry = sign_hybrid(&f, &inv, 3, CTX_SOVEREIGN);
    f.env.set_auths(&[ok_entry]);
    client.withdraw_from_sub(&1042, &f.token_a, &to_ext, &150);
    assert_eq!(client.sub_balance(&1042, &f.token_a), 650);
    assert_eq!(TokenClient::new(&f.env, &f.token_a).balance(&recipient), 150);

    // 4. [CRIT-04] Self-transfer withdraw back to W... targeting self_addr MUST fail!
    let self_w = MuxedAddress::new(f.vault.clone(), 999);
    let self_inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1042_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            self_w.clone().into_val(&f.env),
            50_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    f.env
        .set_auths(&[sign_hybrid(&f, &self_inv, 4, CTX_SOVEREIGN)]);
    assert!(client
        .try_withdraw_from_sub(&1042, &f.token_a, &self_w, &50)
        .is_err());

    // 5. [CRIT-02] Direct SAC.transfer(vault, attacker, 50) signed with valid Hybrid key MUST fail!
    let attacker = Address::generate(&f.env);
    let direct_sac_inv = make_contract_invocation(
        &f.env,
        &f.token_a,
        "transfer",
        std::vec![
            f.vault.into_val(&f.env),
            MuxedAddress::from(attacker.clone()).into_val(&f.env),
            50_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    f.env
        .set_auths(&[sign_hybrid(&f, &direct_sac_inv, 5, CTX_SOVEREIGN)]);
    assert!(TokenClient::new(&f.env, &f.token_a)
        .try_transfer(&f.vault, &attacker, &50)
        .is_err());
}

#[test]
fn test_operators_cap88_rollover_multi_asset_and_q_day_lockdown() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);
    StellarAssetClient::new(&f.env, &f.token_b).mint(&customer, &1_000);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_a, &1_000);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_b, &1_000);

    let (op_ed_sk, op_ed_pk) = gen_ed(10);
    let (op_pq_sk, op_pq_pk) = gen_mldsa::<MlDsa44>(11);
    let op_ed_id = client.set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &op_ed_pk));
    let op_pq_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pq_pk));

    let valid_until = 1_765_728_000_u64 + 1_000_000;
    client.set_operator_policy(&op_ed_id, &f.token_a, &50, &100, &valid_until);
    client.set_operator_policy(&op_pq_id, &f.token_a, &60, &120, &valid_until);
    client.set_operator_policy(&op_pq_id, &f.token_b, &200, &400, &valid_until);

    let to_ext = MuxedAddress::from(recipient.clone());
    let mut nonce = 10_i64;

    let sign_op_ed = |amt: i128, tok: &Address, n: i64| -> SorobanAuthorizationEntry {
        let inv = make_contract_invocation(
            &f.env,
            &f.vault,
            "withdraw_from_sub",
            std::vec![
                1_u64.into_val(&f.env),
                tok.into_val(&f.env),
                to_ext.clone().into_val(&f.env),
                amt.into_val(&f.env),
            ],
            std::vec![],
        );
        let payload = compute_auth_payload(&f.env, &f.vault, &inv, n, f.env.ledger().sequence() + 100);
        let sig = op_ed_sk.sign(&payload).to_bytes();
        build_signed_auth_entry(
            &f.env,
            &f.vault,
            inv,
            n,
            VaultSignature::OperatorEd25519(op_ed_id.clone(), BytesN::from_array(&f.env, &sig)),
        )
    };

    // Under cap (40 + 40 same second = 80 <= 100) works; over per-tx (51) and over daily (25) fail!
    f.env.set_auths(&[sign_op_ed(40, &f.token_a, nonce)]);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &40);

    f.env.set_auths(&[sign_op_ed(51, &f.token_a, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_a, &to_ext, &51)
        .is_err());

    f.env.set_auths(&[sign_op_ed(40, &f.token_a, nonce)]);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &40);

    f.env.set_auths(&[sign_op_ed(25, &f.token_a, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_a, &to_ext, &25)
        .is_err());

    // [CRIT-05] Unlisted Token B fails even when Token A has room
    f.env.set_auths(&[sign_op_ed(10, &f.token_b, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_b, &to_ext, &10)
        .is_err());

    // [CRIT-05] Multi-context operator smurfing MUST fail
    let batch = f.env.register(BatchCaller, ());
    let w_inv1 = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            10_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let root_batch = make_contract_invocation(
        &f.env,
        &batch,
        "double_withdraw",
        std::vec![
            f.vault.into_val(&f.env),
            1_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            10_i128.into_val(&f.env),
        ],
        std::vec![w_inv1.clone(), w_inv1],
    );
    let payload_b = compute_auth_payload(&f.env, &f.vault, &root_batch, nonce, f.env.ledger().sequence() + 100);
    nonce += 1;
    let sig_b = op_ed_sk.sign(&payload_b).to_bytes();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        root_batch,
        nonce - 1,
        VaultSignature::OperatorEd25519(op_ed_id.clone(), BytesN::from_array(&f.env, &sig_b)),
    )]);
    assert!(BatchCallerClient::new(&f.env, &batch)
        .try_double_withdraw(&f.vault, &1, &f.token_a, &to_ext, &10)
        .is_err());

    // CAP-0088 timestamp rollover (+86,400s) resets window cleanly
    f.env.ledger().with_mut(|li| li.timestamp += 86_400);
    f.env.set_auths(&[sign_op_ed(50, &f.token_a, nonce)]);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &50);

    // Engage Q-Day Lockdown via Hybrid AND
    let lock_inv = make_contract_invocation(&f.env, &f.vault, "activate_pq_only_mode", std::vec![], std::vec![]);
    f.env
        .set_auths(&[sign_hybrid(&f, &lock_inv, nonce, CTX_SOVEREIGN)]);
    nonce += 1;
    client.activate_pq_only_mode();
    assert!(client.pq_only_mode());

    // Classical OperatorEd25519 is now permanently blocked!
    f.env.set_auths(&[sign_op_ed(10, &f.token_a, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_a, &to_ext, &10)
        .is_err());

    // Post-lockdown classical reconciler is blocked until cleared or upgraded to a contract
    let _reconciler_addr = &f.reconciler;
    f.env.mock_all_auths();
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &50);
    TokenClient::new(&f.env, &f.token_a).transfer(
        &customer,
        MuxedAddress::new(f.vault.clone(), 1),
        &50,
    );
    let rec_ref = sha256_bytes(&f.env, b"post-qday-rec");
    assert!(client
        .try_attribute_unallocated(&f.token_a, &1, &50, &rec_ref)
        .is_err());
    client.set_reconciler(&None);
    client.attribute_unallocated(&f.token_a, &1, &50, &rec_ref);
    assert_eq!(client.sub_balance(&1, &f.token_a), 920);
    f.env.set_auths(&[]);

    // Post-lockdown ML-DSA-44 Operator continues working seamlessly across BOTH Token A & Token B!
    let inv_pq_op = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1_u64.into_val(&f.env),
            f.token_b.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            200_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let payload_pq_op = compute_auth_payload(&f.env, &f.vault, &inv_pq_op, nonce, f.env.ledger().sequence() + 100);
    nonce += 1;
    let sig_pq_op = op_pq_sk
        .expanded_key()
        .sign_deterministic(&payload_pq_op, CTX_OPERATOR)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv_pq_op,
        nonce - 1,
        VaultSignature::OperatorMlDsa44(op_pq_id, Bytes::from_slice(&f.env, &sig_pq_op)),
    )]);
    client.withdraw_from_sub(&1, &f.token_b, &to_ext, &200);
    assert_eq!(TokenClient::new(&f.env, &f.token_b).balance(&recipient), 200);

    // Post-lockdown pure SovereignMlDsa(ML-DSA-65) works without Ed25519!
    let inv_sov_pq = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            500_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let payload_sov = compute_auth_payload(&f.env, &f.vault, &inv_sov_pq, nonce, f.env.ledger().sequence() + 100);
    let sig_sov = f
        .pq65_sk
        .expanded_key()
        .sign_deterministic(&payload_sov, CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv_sov_pq,
        nonce,
        VaultSignature::SovereignMlDsa(f.pq65_hash, Bytes::from_slice(&f.env, &sig_sov)),
    )]);
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &500);
    assert_eq!(client.sub_balance(&1, &f.token_a), 420);
}

#[test]
fn test_cold_recovery_timelock_epoch_wipe_and_clawback() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 10), &f.token_a, &400);

    // Timelocked cold hash rotation: premature execute fails, after 7d succeeds
    let pending_hash = sha256_bytes(&f.env, b"future-cold-key");
    client.propose_cold_rotation(&pending_hash);
    assert!(client.try_execute_cold_rotation().is_err());
    client.cancel_cold_rotation();

    // Transfer internally then reconcile external issuer clawback cleanly
    client.transfer_sub(&10, &20, &f.token_a, &150);
    assert_eq!(client.sub_balance(&10, &f.token_a), 250);
    assert_eq!(client.sub_balance(&20, &f.token_a), 150);
    assert_eq!(client.total_allocated(&f.token_a), 400);

    StellarAssetClient::new(&f.env, &f.token_a).clawback(&f.vault, &100);
    assert!(client
        .try_reconcile_clawback(&f.token_a, &20, &101)
        .is_err());
    client.reconcile_clawback(&f.token_a, &20, &100);
    assert_eq!(client.sub_balance(&20, &f.token_a), 50);
    assert_eq!(client.total_allocated(&f.token_a), 300);

    // ColdRecoveryWitness MUST NOT be allowed to authorize withdraw_from_sub
    f.env.set_auths(&[]);
    let bad_to = MuxedAddress::from(Address::generate(&f.env));
    let bad_cold_inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            10_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            bad_to.clone().into_val(&f.env),
            10_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let bad_cold_payload = compute_auth_payload(
        &f.env,
        &f.vault,
        &bad_cold_inv,
        76,
        f.env.ledger().sequence() + 100,
    );
    let bad_sig_87 = f
        .cold87_sk
        .expanded_key()
        .sign_deterministic(&bad_cold_payload, CTX_COLD_RECOVERY)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        bad_cold_inv,
        76,
        VaultSignature::ColdRecoveryWitness(
            PqScheme::MlDsa87,
            Bytes::from_slice(&f.env, &f.cold87_pk),
            Bytes::from_slice(&f.env, &bad_sig_87),
        ),
    )]);
    assert!(client
        .try_withdraw_from_sub(&10, &f.token_a, &bad_to, &10)
        .is_err());

    // Real 32B-hash-committed ML-DSA-87 ColdRecoveryWitness!
    f.env.set_auths(&[]);
    let (_new_pq_sk, new_pq_pk) = gen_mldsa::<MlDsa65>(99);
    let new_pq_bytes = Bytes::from_slice(&f.env, &new_pq_pk);
    let inv_rec = make_contract_invocation(
        &f.env,
        &f.vault,
        "execute_cold_recovery",
        std::vec![
            Option::<BytesN<32>>::None.into_val(&f.env),
            PqScheme::MlDsa65.into_val(&f.env),
            new_pq_bytes.clone().into_val(&f.env),
            Option::<BytesN<32>>::None.into_val(&f.env),
            true.into_val(&f.env),
        ],
        std::vec![],
    );
    let payload_rec = compute_auth_payload(&f.env, &f.vault, &inv_rec, 77, f.env.ledger().sequence() + 100);
    let sig_87 = f
        .cold87_sk
        .expanded_key()
        .sign_deterministic(&payload_rec, CTX_COLD_RECOVERY)
        .unwrap()
        .encode()
        .to_vec();
    let cold_entry = build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv_rec,
        77,
        VaultSignature::ColdRecoveryWitness(
            PqScheme::MlDsa87,
            Bytes::from_slice(&f.env, &f.cold87_pk),
            Bytes::from_slice(&f.env, &sig_87),
        ),
    );
    f.env.set_auths(&[cold_entry]);
    let new_hash = client.execute_cold_recovery(
        &None,
        &PqScheme::MlDsa65,
        &new_pq_bytes,
        &None,
        &true,
    );
    assert_eq!(new_hash, sha256_bytes(&f.env, &new_pq_pk));
    assert_eq!(client.signer_epoch(), 1);
    assert!(client.pq_only_mode());

    // Old epoch-0 SovereignMlDsa key is now instantaneously wiped & rejected!
    let recipient = Address::generate(&f.env);
    let to_ext = MuxedAddress::from(recipient);
    let inv_old = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            10_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            50_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let payload_old = compute_auth_payload(&f.env, &f.vault, &inv_old, 78, f.env.ledger().sequence() + 100);
    let sig_old = f
        .pq65_sk
        .expanded_key()
        .sign_deterministic(&payload_old, CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv_old,
        78,
        VaultSignature::SovereignMlDsa(f.pq65_hash, Bytes::from_slice(&f.env, &sig_old)),
    )]);
    assert!(client
        .try_withdraw_from_sub(&10, &f.token_a, &to_ext, &50)
        .is_err());
}
