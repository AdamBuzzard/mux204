extern crate std;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey as MldsaSigningKey};
use mux204_verifier::mldsa::{
    PqScheme, CTX_COLD_RECOVERY, CTX_OPERATOR, CTX_SOVEREIGN,
};
use proptest::prelude::*;
use soroban_sdk::{
    auth::{Context, ContractContext, CreateContractHostFnContext, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    testutils::{Address as _, IssuerFlags, Ledger, MuxedAddress as _},
    token::{Client as TokenClient, StellarAssetClient},
    vec,
    xdr::{
        HashIdPreimage, HashIdPreimageSorobanAuthorizationWithAddress, InvokeContractArgs,
        Limits, ScAddress, ScError, ScSymbol, ScVal, SorobanAddressCredentials,
        SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, StringM, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, ContractExecutable, Env, IntoVal, MuxedAddress, Symbol, TryFromVal,
    Val,
};

use crate::{DataKey, Error, Mux204, Mux204Client, OperatorScheme, VaultSignature};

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

fn sign_hybrid(
    f: &Fixture,
    inv: &SorobanAuthorizedInvocation,
    nonce: i64,
    ctx: &[u8],
) -> SorobanAuthorizationEntry {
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

fn check_auth_direct(
    env: &Env,
    vault: &Address,
    payload: [u8; 32],
    sig: VaultSignature,
    contexts: soroban_sdk::Vec<Context>,
) -> Result<(), Error> {
    let h: Hash<32> = env.crypto().sha256(&Bytes::from_slice(env, &payload));
    env.as_contract(vault, || Mux204::__check_auth(env.clone(), h, sig, contexts))
}

fn direct_digest(env: &Env, seed_bytes: &[u8]) -> [u8; 32] {
    env.crypto()
        .sha256(&Bytes::from_slice(env, seed_bytes))
        .to_bytes()
        .to_array()
}

fn withdraw_context(
    env: &Env,
    vault: &Address,
    mux_id: u64,
    token: &Address,
    to: &MuxedAddress,
    amount: i128,
) -> Context {
    Context::Contract(ContractContext {
        contract: vault.clone(),
        fn_name: Symbol::new(env, "withdraw_from_sub"),
        args: vec![
            env,
            mux_id.into_val(env),
            token.into_val(env),
            to.clone().into_val(env),
            amount.into_val(env),
        ],
    })
}

#[test]
fn test_atomic_deposit_and_ingress_guards() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);

    let w_1042 = MuxedAddress::new(f.vault.clone(), 1042);
    assert_eq!(
        client.try_deposit_muxed(&customer, &w_1042, &f.token_a, &0),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_deposit_muxed(&customer, MuxedAddress::from(f.vault.clone()), &f.token_a, &10),
        Err(Ok(Error::MissingMuxId))
    );

    client.deposit_muxed(&customer, &w_1042, &f.token_a, &600);
    assert_eq!(client.sub_balance(&1042, &f.token_a), 600);
    assert_eq!(client.total_allocated(&f.token_a), 600);
    assert_eq!(client.unallocated_balance(&f.token_a), 0);

    // Block invoker-auth self-drain: from == self_addr must fail!
    assert_eq!(
        client.try_deposit_muxed(&f.vault, &w_1042, &f.token_a, &500),
        Err(Ok(Error::InvalidDeposit))
    );

    // Block wrong W... base address targeting a different contract!
    let other_contract = f.env.register(DummyContract, ());
    let wrong_w = MuxedAddress::new(other_contract, 1042);
    assert_eq!(
        client.try_deposit_muxed(&customer, &wrong_w, &f.token_a, &100),
        Err(Ok(Error::InvalidMuxTarget))
    );

    // Block non-SAC arbitrary Wasm contracts.
    let fake_token = f.env.register(DummyContract, ());
    assert_eq!(
        client.try_deposit_muxed(&customer, &w_1042, &fake_token, &100),
        Err(Ok(Error::UnsupportedToken))
    );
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

    // Replaying ref1 fails with exact AlreadyAttributed error
    assert_eq!(
        client.try_attribute_unallocated(&f.token_a, &1042, &1, &ref1),
        Err(Ok(Error::AlreadyAttributed))
    );

    // Over-allocating beyond sac.balance fails even with a fresh ref_hash
    let ref2 = sha256_bytes(&f.env, b"tx2:0:0");
    assert_eq!(
        client.try_attribute_unallocated(&f.token_a, &1042, &1, &ref2),
        Err(Ok(Error::InsolventPool))
    );
}

#[test]
fn test_hybrid_truth_table_withdraw_and_direct_sac_blocked() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);
    client.deposit_muxed(
        &customer,
        MuxedAddress::new(f.vault.clone(), 1042),
        &f.token_a,
        &800,
    );

    f.env.set_auths(&[]);
    let to_ext = MuxedAddress::from(recipient.clone());
    let w_ctx = withdraw_context(&f.env, &f.vault, 1042, &f.token_a, &to_ext, 150);
    let w_contexts = vec![&f.env, w_ctx];

    // 1. Pre-lockdown pure SovereignMlDsa MUST fail (#9 HybridRequired)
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
    let pq_sig_enum =
        VaultSignature::SovereignMlDsa(f.pq65_hash.clone(), Bytes::from_slice(&f.env, &pq_only_sig));
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, payload1, pq_sig_enum.clone(), w_contexts.clone()),
        Err(Error::HybridRequired)
    );
    f.env.set_auths(&[build_signed_auth_entry(&f.env, &f.vault, inv.clone(), 1, pq_sig_enum)]);
    assert!(client
        .try_withdraw_from_sub(&1042, &f.token_a, &to_ext, &150)
        .is_err());

    // 2. Hybrid Truth Table: wrong FIPS 204 context (bad PQ, good Ed) MUST trap/fail
    f.env.set_auths(&[sign_hybrid(&f, &inv, 2, CTX_OPERATOR)]);
    assert!(client
        .try_withdraw_from_sub(&1042, &f.token_a, &to_ext, &150)
        .is_err());

    // 3. Hybrid Truth Table: valid PQ + bad Ed25519 signature MUST fail
    let bad_ed_sig = f.ed_sk.sign(&[0xAAu8; 32]).to_bytes();
    let payload_bad_ed = compute_auth_payload(&f.env, &f.vault, &inv, 20, f.env.ledger().sequence() + 100);
    let pq_good = f
        .pq65_sk
        .expanded_key()
        .sign_deterministic(&payload_bad_ed, CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv.clone(),
        20,
        VaultSignature::Hybrid(
            BytesN::from_array(&f.env, &f.ed_pk),
            BytesN::from_array(&f.env, &bad_ed_sig),
            f.pq65_hash.clone(),
            Bytes::from_slice(&f.env, &pq_good),
        ),
    )]);
    assert!(client
        .try_withdraw_from_sub(&1042, &f.token_a, &to_ext, &150)
        .is_err());

    // 4. Valid Hybrid AND succeeds!
    f.env.set_auths(&[sign_hybrid(&f, &inv, 3, CTX_SOVEREIGN)]);
    client.withdraw_from_sub(&1042, &f.token_a, &to_ext, &150);
    assert_eq!(client.sub_balance(&1042, &f.token_a), 650);
    assert_eq!(TokenClient::new(&f.env, &f.token_a).balance(&recipient), 150);

    // 5. Self-transfer withdraw back to W... targeting self_addr MUST fail (#23)!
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
    assert_eq!(
        client.try_withdraw_from_sub(&1042, &f.token_a, &self_w, &50),
        Err(Ok(Error::SelfTransferNotAllowed))
    );

    // 6. Direct SAC.transfer(vault, attacker, 50) fails #4 DirectExternalCallForbidden!
    let attacker = Address::generate(&f.env);
    let ext_contexts = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.token_a.clone(),
            fn_name: Symbol::new(&f.env, "transfer"),
            args: vec![
                &f.env,
                f.vault.clone().into_val(&f.env),
                MuxedAddress::from(attacker.clone()).into_val(&f.env),
                50_i128.into_val(&f.env),
            ],
        }),
    ];
    let ext_sig = VaultSignature::Hybrid(
        BytesN::from_array(&f.env, &f.ed_pk),
        BytesN::from_array(&f.env, &f.ed_sk.sign(&[0x11; 32]).to_bytes()),
        f.pq65_hash.clone(),
        Bytes::from_slice(&f.env, &pq_good),
    );
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x11; 32], ext_sig, ext_contexts),
        Err(Error::DirectExternalCallForbidden)
    );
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
fn test_operators_cap88_per_ledger_smurfing_and_q_day_lockdown() {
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

    let make_op_ed_entry = |amt: i128, tok: &Address, n: i64| -> SorobanAuthorizationEntry {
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

    // Advance ledger seq between valid operator withdrawals (per-ledger spend = 40 <= 50)
    f.env.set_auths(&[make_op_ed_entry(40, &f.token_a, nonce)]);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &40);

    // Attempting a second withdrawal of 15 in the SAME ledger (40 + 15 = 55 > 50) MUST fail PerTxCapExceeded (#13)!
    let d22 = direct_digest(&f.env, &[0x22; 32]);
    let same_ledger_sig = VaultSignature::OperatorEd25519(
        op_ed_id.clone(),
        BytesN::from_array(&f.env, &op_ed_sk.sign(&d22).to_bytes()),
    );
    let c_smurf = vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_a, &to_ext, 15)];
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x22; 32], same_ledger_sig.clone(), c_smurf),
        Err(Error::PerTxCapExceeded)
    );

    // Multi-entry BatchCaller atomic burst in SAME ledger (30 + 30 = 60 > per_tx_cap 50) MUST fail!
    let batch = f.env.register(BatchCaller, ());
    let e_batch_1 = make_op_ed_entry(30, &f.token_a, nonce);
    nonce += 1;
    let e_batch_2 = make_op_ed_entry(30, &f.token_a, nonce);
    nonce += 1;
    f.env.set_auths(&[e_batch_1, e_batch_2]);
    assert!(BatchCallerClient::new(&f.env, &batch)
        .try_double_withdraw(&f.vault, &1, &f.token_a, &to_ext, &30)
        .is_err());

    // True MultiContextForbiddenForOperator (#5) when 2 self-contract contexts share one auth entry!
    let c1 = withdraw_context(&f.env, &f.vault, 1, &f.token_a, &to_ext, 10);
    let two_ctx = vec![&f.env, c1.clone(), c1];
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x22; 32], same_ledger_sig, two_ctx),
        Err(Error::MultiContextForbiddenForOperator)
    );

    // Advance ledger seq, confirm 51 fails PerTxCapExceeded, then withdraw 40 (daily = 80 <= 100), then 25 fails DailyCapExceeded (#14)
    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    f.env.set_auths(&[make_op_ed_entry(51, &f.token_a, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_a, &to_ext, &51)
        .is_err());

    f.env.set_auths(&[make_op_ed_entry(40, &f.token_a, nonce)]);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &40);

    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    f.env.set_auths(&[make_op_ed_entry(25, &f.token_a, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_a, &to_ext, &25)
        .is_err());

    // Unlisted Token B fails OperatorTokenNotAllowed (#12)
    let d33 = direct_digest(&f.env, &[0x33; 32]);
    let b_ctx = vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_b, &to_ext, 10)];
    let b_sig = VaultSignature::OperatorEd25519(
        op_ed_id.clone(),
        BytesN::from_array(&f.env, &op_ed_sk.sign(&d33).to_bytes()),
    );
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x33; 32], b_sig, b_ctx),
        Err(Error::OperatorTokenNotAllowed)
    );

    // CAP-0088 timestamp rollover (+86,400s) + ledger advance resets window cleanly
    f.env.ledger().with_mut(|li| {
        li.timestamp += 86_400;
        li.sequence_number += 1;
    });
    f.env.set_auths(&[make_op_ed_entry(50, &f.token_a, nonce)]);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &50);

    // Engage Q-Day Lockdown via Hybrid AND
    let lock_inv = make_contract_invocation(&f.env, &f.vault, "activate_pq_only_mode", std::vec![], std::vec![]);
    f.env
        .set_auths(&[sign_hybrid(&f, &lock_inv, nonce, CTX_SOVEREIGN)]);
    nonce += 1;
    client.activate_pq_only_mode();
    assert!(client.pq_only_mode());

    // Classical OperatorEd25519 is permanently blocked (#8 PqOnlyModeActive)
    let d44 = direct_digest(&f.env, &[0x44; 32]);
    let ed_post_ctx = vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_a, &to_ext, 10)];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x44; 32],
            VaultSignature::OperatorEd25519(
                op_ed_id.clone(),
                BytesN::from_array(&f.env, &op_ed_sk.sign(&d44).to_bytes())
            ),
            ed_post_ctx
        ),
        Err(Error::PqOnlyModeActive)
    );
    f.env.set_auths(&[make_op_ed_entry(10, &f.token_a, nonce)]);
    nonce += 1;
    assert!(client
        .try_withdraw_from_sub(&1, &f.token_a, &to_ext, &10)
        .is_err());

    // Classical Sovereign/Operator additions also blocked post-lockdown (#8 PqOnlyModeActive)
    let _reconciler_addr = &f.reconciler;
    f.env.mock_all_auths();
    assert_eq!(
        client.try_add_sovereign_ed25519(&BytesN::from_array(&f.env, &[0x77; 32])),
        Err(Ok(Error::PqOnlyModeActive))
    );
    assert_eq!(
        client.try_set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &[0x77; 32])),
        Err(Ok(Error::PqOnlyModeActive))
    );

    // Post-lockdown classical reconciler is blocked until cleared
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &50);
    TokenClient::new(&f.env, &f.token_a).transfer(
        &customer,
        MuxedAddress::new(f.vault.clone(), 1),
        &50,
    );
    let rec_ref = sha256_bytes(&f.env, b"post-qday-rec");
    assert_eq!(
        client.try_attribute_unallocated(&f.token_a, &1, &50, &rec_ref),
        Err(Ok(Error::ReconcilerBlockedInPqMode))
    );
    client.set_reconciler(&None);
    client.attribute_unallocated(&f.token_a, &1, &50, &rec_ref);
    assert_eq!(client.sub_balance(&1, &f.token_a), 920);
    f.env.set_auths(&[]);

    // Post-lockdown ML-DSA-44 Operator continues working seamlessly across BOTH Token A & Token B!
    f.env.ledger().with_mut(|li| li.sequence_number += 1);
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
    let payload_pq_op =
        compute_auth_payload(&f.env, &f.vault, &inv_pq_op, nonce, f.env.ledger().sequence() + 100);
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
    let payload_sov =
        compute_auth_payload(&f.env, &f.vault, &inv_sov_pq, nonce, f.env.ledger().sequence() + 100);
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
fn test_cold_recovery_timelock_epoch_wipe_monotonic_lockdown_and_clawback() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 10), &f.token_a, &400);

    // Timelocked cold hash rotation: premature execute fails (#26), cancel removes (#25)
    assert_eq!(
        client.try_execute_cold_rotation(),
        Err(Ok(Error::ColdRotationNotPending))
    );
    let pending_hash = sha256_bytes(&f.env, b"future-cold-key");
    client.propose_cold_rotation(&pending_hash);
    assert_eq!(
        client.try_execute_cold_rotation(),
        Err(Ok(Error::ColdRotationTimelocked))
    );
    client.cancel_cold_rotation();
    assert_eq!(
        client.try_execute_cold_rotation(),
        Err(Ok(Error::ColdRotationNotPending))
    );

    // Transfer internally then reconcile external issuer clawback cleanly
    client.transfer_sub(&10, &20, &f.token_a, &150);
    assert_eq!(client.sub_balance(&10, &f.token_a), 250);
    assert_eq!(client.sub_balance(&20, &f.token_a), 150);
    assert_eq!(client.total_allocated(&f.token_a), 400);

    assert_eq!(
        client.try_reconcile_clawback(&f.token_a, &20, &1),
        Err(Ok(Error::InvalidClawbackReconcile))
    );
    StellarAssetClient::new(&f.env, &f.token_a).clawback(&f.vault, &100);
    assert_eq!(
        client.try_reconcile_clawback(&f.token_a, &20, &101),
        Err(Ok(Error::InvalidClawbackReconcile))
    );
    client.reconcile_clawback(&f.token_a, &20, &100);
    assert_eq!(client.sub_balance(&20, &f.token_a), 50);
    assert_eq!(client.total_allocated(&f.token_a), 300);

    // Queue a pending upgrade and confirm cold recovery clears PendingUpgrade + Reconciler!
    let dummy_wasm_hash = sha256_bytes(&f.env, b"pending-upgrade-wasm");
    client.propose_upgrade(&dummy_wasm_hash);

    // ColdRecoveryWitness MUST NOT be allowed to authorize withdraw_from_sub (#3 UnauthorizedContext)
    f.env.set_auths(&[]);
    let bad_to = MuxedAddress::from(Address::generate(&f.env));
    let bad_sig_87 = f
        .cold87_sk
        .expanded_key()
        .sign_deterministic(&[0x55; 32], CTX_COLD_RECOVERY)
        .unwrap()
        .encode()
        .to_vec();
    let bad_cold_sig = VaultSignature::ColdRecoveryWitness(
        PqScheme::MlDsa87,
        Bytes::from_slice(&f.env, &f.cold87_pk),
        Bytes::from_slice(&f.env, &bad_sig_87),
    );
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x55; 32],
            bad_cold_sig,
            vec![&f.env, withdraw_context(&f.env, &f.vault, 10, &f.token_a, &bad_to, 10)]
        ),
        Err(Error::UnauthorizedContext)
    );

    // Real 32B-hash-committed ML-DSA-87 ColdRecoveryWitness!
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
    let payload_rec =
        compute_auth_payload(&f.env, &f.vault, &inv_rec, 77, f.env.ledger().sequence() + 100);
    let sig_87 = f
        .cold87_sk
        .expanded_key()
        .sign_deterministic(&payload_rec, CTX_COLD_RECOVERY)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv_rec,
        77,
        VaultSignature::ColdRecoveryWitness(
            PqScheme::MlDsa87,
            Bytes::from_slice(&f.env, &f.cold87_pk),
            Bytes::from_slice(&f.env, &sig_87),
        ),
    )]);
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

    // Verify Reconciler & PendingUpgrade were wiped AND PqOnlyMode cannot downgrade!
    f.env.as_contract(&f.vault, || {
        assert!(!f.env.storage().instance().has(&DataKey::Reconciler));
        assert!(!f.env.storage().instance().has(&DataKey::PendingUpgrade));
    });
    f.env.mock_all_auths();
    assert_eq!(
        client.try_execute_cold_recovery(
            &Some(BytesN::from_array(&f.env, &[0x88; 32])),
            &PqScheme::MlDsa65,
            &new_pq_bytes,
            &None,
            &false,
        ),
        Err(Ok(Error::PqOnlyModeActive))
    );
    let (_, newer_pk) = gen_mldsa::<MlDsa65>(100);
    let epoch2_hash = client.execute_cold_recovery(
        &None,
        &PqScheme::MlDsa65,
        &Bytes::from_slice(&f.env, &newer_pk),
        &None,
        &false,
    );
    assert_ne!(epoch2_hash, new_hash);
    assert!(client.pq_only_mode());

    // Old epoch-0 SovereignMlDsa key is wiped & rejected (#6 InvalidSigner)
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x66; 32],
            VaultSignature::SovereignMlDsa(f.pq65_hash, Bytes::from_slice(&f.env, &[0u8; 3309])),
            vec![&f.env, withdraw_context(&f.env, &f.vault, 10, &f.token_a, &bad_to, 50)]
        ),
        Err(Error::InvalidSigner)
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #39)")]
fn test_constructor_rejects_zero_ed_pk() {
    let env = Env::default();
    let zero32 = BytesN::from_array(&env, &[0u8; 32]);
    let (_, pq_pk) = gen_mldsa::<MlDsa65>(5);
    env.register(
        Mux204,
        (
            zero32,
            PqScheme::MlDsa65,
            Bytes::from_slice(&env, &pq_pk),
            sha256_bytes(&env, b"cold"),
            Option::<Address>::None,
        ),
    );
}

#[test]
fn test_timelocked_upgrades_freeze_and_zero_guards() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);

    // Reject [0u8; 32] across setters
    let zero32 = BytesN::from_array(&f.env, &[0u8; 32]);

    assert_eq!(
        client.try_add_sovereign_ed25519(&zero32),
        Err(Ok(Error::ZeroKeyOrHashNotAllowed))
    );
    assert_eq!(
        client.try_set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &[0u8; 32])),
        Err(Ok(Error::ZeroKeyOrHashNotAllowed))
    );
    assert_eq!(
        client.try_propose_cold_rotation(&zero32),
        Err(Ok(Error::ZeroKeyOrHashNotAllowed))
    );
    assert_eq!(
        client.try_propose_upgrade(&zero32),
        Err(Ok(Error::ZeroKeyOrHashNotAllowed))
    );

    // Timelocked upgrade lifecycle
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(Error::UpgradeNotPending))
    );
    let mut min_wasm_bytes = std::vec![0x00_u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let sec_name = b"contractenvmetav0";
    // ScEnvMetaEntry::InterfaceVersion(protocol = 30, pre_release = 0) XDR = 12 bytes
    let meta_payload: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0];
    let sec_len = (1 + sec_name.len() + meta_payload.len()) as u8;
    min_wasm_bytes.push(0x00); // custom section id
    min_wasm_bytes.push(sec_len);
    min_wasm_bytes.push(sec_name.len() as u8);
    min_wasm_bytes.extend_from_slice(sec_name);
    min_wasm_bytes.extend_from_slice(&meta_payload);
    let min_wasm = Bytes::from_slice(&f.env, &min_wasm_bytes);
    let uploaded_hash = f.env.deployer().upload_contract_wasm(min_wasm);
    client.propose_upgrade(&uploaded_hash);
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(Error::UpgradeTimelocked))
    );

    client.cancel_upgrade();
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(Error::UpgradeNotPending))
    );

    // Re-propose, advance 7 days (+604_800s), and execute cleanly
    client.propose_upgrade(&uploaded_hash);
    f.env.ledger().with_mut(|li| li.timestamp += 604_800);
    client.execute_upgrade();

    // Freeze upgrades permanently
    let f2 = setup();
    f2.env.mock_all_auths();
    let c2 = Mux204Client::new(&f2.env, &f2.vault);
    assert!(!c2.upgrades_frozen());
    c2.freeze_upgrades();
    assert!(c2.upgrades_frozen());
    assert_eq!(
        c2.try_propose_upgrade(&sha256_bytes(&f2.env, b"after-freeze")),
        Err(Ok(Error::UpgradesFrozen))
    );
}

#[test]
fn test_operator_gen_wipe_cap_range_zero_balance_and_ttl_helpers() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 7), &f.token_a, &500);

    let (op_sk, op_pk) = gen_ed(21);
    let op_id = client.set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &op_pk));

    // Invalid cap range & non-SAC token blocked
    assert_eq!(
        client.try_set_operator_policy(&op_id, &f.token_a, &101, &100, &(1_765_728_000 + 1000)),
        Err(Ok(Error::InvalidCapRange))
    );
    let fake_tok = f.env.register(DummyContract, ());
    assert_eq!(
        client.try_set_operator_policy(&op_id, &fake_tok, &10, &100, &(1_765_728_000 + 1000)),
        Err(Ok(Error::UnsupportedToken))
    );

    client.set_operator_policy(&op_id, &f.token_a, &50, &100, &(1_765_728_000 + 1000));
    // Revoke wipes policies in O(1) via OperatorGen; re-adding does NOT resurrect Token A policy!
    client.revoke_operator(&op_id);
    let op_id_readded = client.set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &op_pk));
    assert_eq!(op_id_readded, op_id);

    let to_ext = MuxedAddress::from(recipient.clone());
    let d12 = direct_digest(&f.env, &[0x12; 32]);
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x12; 32],
            VaultSignature::OperatorEd25519(
                op_id.clone(),
                BytesN::from_array(&f.env, &op_sk.sign(&d12).to_bytes())
            ),
            vec![&f.env, withdraw_context(&f.env, &f.vault, 7, &f.token_a, &to_ext, 10)]
        ),
        Err(Error::OperatorTokenNotAllowed)
    );

    // Re-add policy, test remove_operator_policy, and test zero-balance persistent removal
    client.set_operator_policy(&op_id, &f.token_a, &50, &100, &(1_765_728_000 + 1000));
    client.remove_operator_policy(&op_id, &f.token_a);
    let d13 = direct_digest(&f.env, &[0x13; 32]);
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x13; 32],
            VaultSignature::OperatorEd25519(
                op_id.clone(),
                BytesN::from_array(&f.env, &op_sk.sign(&d13).to_bytes())
            ),
            vec![&f.env, withdraw_context(&f.env, &f.vault, 7, &f.token_a, &to_ext, 10)]
        ),
        Err(Error::OperatorTokenNotAllowed)
    );

    // Transfer entire sub_balance to mux 8, then withdraw full 500 -> both SubBalance & TotalAllocated removed!
    client.transfer_sub(&7, &8, &f.token_a, &500);
    f.env.as_contract(&f.vault, || {
        assert!(!f.env.storage().persistent().has(&DataKey::SubBalance(7, f.token_a.clone())));
        assert!(f.env.storage().persistent().has(&DataKey::SubBalance(8, f.token_a.clone())));
    });
    client.withdraw_from_sub(&8, &f.token_a, &to_ext, &500);
    assert_eq!(client.sub_balance(&8, &f.token_a), 0);
    assert_eq!(client.total_allocated(&f.token_a), 0);
    f.env.as_contract(&f.vault, || {
        assert!(!f.env.storage().persistent().has(&DataKey::SubBalance(8, f.token_a.clone())));
        assert!(!f.env.storage().persistent().has(&DataKey::TotalAllocated(f.token_a.clone())));
    });

    // Permissionless TTL extenders work cleanly after ledger sequence advances
    f.env.ledger().with_mut(|li| li.sequence_number += 2_000);
    client.extend_ttl(
        &vec![&f.env, f.pq65_hash.clone()],
        &vec![&f.env, BytesN::from_array(&f.env, &f.ed_pk)],
        &vec![&f.env, f.token_a.clone()],
    );
    client.extend_operator_ttl(&op_id, &vec![&f.env, f.token_a.clone()]);
    client.extend_sub_ttl(&7, &vec![&f.env, f.token_a.clone()]);
}

#[test]
fn test_xdr_discriminant_freeze_snapshot() {
    let env = Env::default();
    let tok = Address::generate(&env);
    let h = BytesN::from_array(&env, &[0x11u8; 32]);
    let s64 = BytesN::from_array(&env, &[0x22u8; 64]);

    let v_err_1: Val = Error::AlreadyInitialized.into_val(&env);
    let v_err_40: Val = Error::InvalidCapRange.into_val(&env);
    let sc_err_1: ScVal = ScVal::try_from_val(&env, &v_err_1).unwrap();
    let sc_err_40: ScVal = ScVal::try_from_val(&env, &v_err_40).unwrap();
    assert_eq!(sc_err_1, ScVal::Error(soroban_sdk::xdr::ScError::Contract(1)));
    assert_eq!(sc_err_40, ScVal::Error(soroban_sdk::xdr::ScError::Contract(40)));

    let v_pq: Val = PqScheme::MlDsa65.into_val(&env);
    let v_op: Val = OperatorScheme::MlDsa44.into_val(&env);
    let sc_pq: ScVal = ScVal::try_from_val(&env, &v_pq).unwrap();
    let sc_op: ScVal = ScVal::try_from_val(&env, &v_op).unwrap();
    assert_eq!(sc_pq, ScVal::U32(1));
    assert_eq!(sc_op, ScVal::U32(1));

    // Tuple VaultSignature encodes as Vec([Symbol(Variant), ...])
    let v_sig: Val = VaultSignature::OperatorEd25519(h.clone(), s64).into_val(&env);
    let sig_sc: ScVal = ScVal::try_from_val(&env, &v_sig).unwrap();
    match sig_sc {
        ScVal::Vec(Some(v)) => {
            assert_eq!(v.len(), 3);
            assert_eq!(v[0], ScVal::Symbol(ScSymbol(StringM::try_from("OperatorEd25519").unwrap())));
        }
        other => panic!("unexpected VaultSignature ScVal: {:?}", other),
    }

    // DataKey::OperatorPolicy preserves 5-element tuple layout
    let v_dk: Val = DataKey::OperatorPolicy(1, h, 2, tok).into_val(&env);
    let dk_sc: ScVal = ScVal::try_from_val(&env, &v_dk).unwrap();
    match dk_sc {
        ScVal::Vec(Some(v)) => {
            assert_eq!(v.len(), 5);
            assert_eq!(v[0], ScVal::Symbol(ScSymbol(StringM::try_from("OperatorPolicy").unwrap())));
        }
        other => panic!("unexpected DataKey ScVal: {:?}", other),
    }
}

#[test]
fn test_golden_vector_mldsa65_cross_impl() {
    let env = Env::default();
    let (pq_sk, pq_pk) = gen_mldsa::<MlDsa65>(0x24);
    let pk_hash = sha256_bytes(&env, &pq_pk);
    let payload = [0x55u8; 32];
    let sig = pq_sk
        .expanded_key()
        .sign_deterministic(&payload, CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    let sig_hash = sha256_bytes(&env, &sig);

    let ctx_bytes = Bytes::from_slice(&env, CTX_SOVEREIGN);
    let pk_bytes = BytesN::<1952>::try_from(&Bytes::from_slice(&env, &pq_pk)).unwrap();
    let sig_bytes = BytesN::<3309>::try_from(&Bytes::from_slice(&env, &sig)).unwrap();
    env.crypto()
        .ml_dsa_65_verify(&pk_bytes, &Bytes::from_slice(&env, &payload), &sig_bytes, &ctx_bytes);

    // Matches packages/sdk/test/sdk.test.mjs @noble/post-quantum ML-DSA-65 golden vector byte-for-byte
    assert_eq!(
        pk_hash.to_array(),
        [
            0xa8, 0x40, 0x92, 0x0f, 0x30, 0xf6, 0xac, 0xb0, 0xcb, 0xf6, 0x8e, 0x91, 0xfc, 0x53,
            0x2d, 0xa5, 0xbb, 0xc8, 0x05, 0x52, 0x1a, 0x77, 0x04, 0xcb, 0xef, 0x71, 0x20, 0x1a,
            0x5a, 0xba, 0x7f, 0xf8,
        ]
    );
    assert_eq!(
        sig_hash.to_array(),
        [
            0x7b, 0xdf, 0x0f, 0x4e, 0x7e, 0x94, 0x72, 0xab, 0x63, 0x5a, 0x03, 0x28, 0x2f, 0x9a,
            0xbf, 0xad, 0x6b, 0x86, 0x40, 0x4f, 0x32, 0x80, 0x8a, 0x82, 0xab, 0x67, 0xab, 0xb6,
            0x1f, 0x16, 0x9a, 0x04,
        ]
    );
}

#[derive(Clone, Debug)]
enum ModelOp {
    DepositMux(u8, bool, i128),
    PassiveTransfer(u8, bool, i128),
    WithdrawSov(u8, bool, i128),
    TransferSub(u8, u8, bool, i128),
    SweepUnalloc(bool, i128),
    Lockdown,
    AdvanceDay,
}

fn model_op_strategy() -> impl Strategy<Value = ModelOp> {
    prop_oneof![
        4 => (0u8..4, any::<bool>(), 1i128..200).prop_map(|(s, tok, a)| ModelOp::DepositMux(s, tok, a)),
        3 => (0u8..4, any::<bool>(), 1i128..200).prop_map(|(s, tok, a)| ModelOp::PassiveTransfer(s, tok, a)),
        3 => (0u8..4, any::<bool>(), 1i128..200).prop_map(|(s, tok, a)| ModelOp::WithdrawSov(s, tok, a)),
        2 => (0u8..4, 0u8..4, any::<bool>(), 1i128..150).prop_map(|(a, b, tok, amt)| ModelOp::TransferSub(a, b, tok, amt)),
        2 => (any::<bool>(), 1i128..150).prop_map(|(tok, a)| ModelOp::SweepUnalloc(tok, a)),
        1 => Just(ModelOp::Lockdown),
        1 => Just(ModelOp::AdvanceDay),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_mux204_pool_solvency_and_auth_invariants(ops in prop::collection::vec(model_op_strategy(), 1..25)) {
        let f = setup();
        f.env.mock_all_auths();
        let client = Mux204Client::new(&f.env, &f.vault);
        client.set_reconciler(&None);

        let customer = Address::generate(&f.env);
        let ext = MuxedAddress::from(Address::generate(&f.env));
        StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &100_000);
        StellarAssetClient::new(&f.env, &f.token_b).mint(&customer, &100_000);
        let sac_a = TokenClient::new(&f.env, &f.token_a);
        let sac_b = TokenClient::new(&f.env, &f.token_b);

        let mut expected_pq_only = false;
        let mut attr_counter = 0u64;

        for op in ops {
            match op {
                ModelOp::DepositMux(sub, use_b, amt) => {
                    let tok = if use_b { &f.token_b } else { &f.token_a };
                    let _ = client.try_deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), u64::from(sub)), tok, &amt);
                }
                ModelOp::PassiveTransfer(sub, use_b, amt) => {
                    let tok = if use_b { &f.token_b } else { &f.token_a };
                    let sac = if use_b { &sac_b } else { &sac_a };
                    sac.transfer(&customer, MuxedAddress::new(f.vault.clone(), u64::from(sub)), &amt);
                    attr_counter += 1;
                    let ref_h = sha256_bytes(&f.env, &attr_counter.to_be_bytes());
                    let _ = client.try_attribute_unallocated(tok, &u64::from(sub), &amt, &ref_h);
                }
                ModelOp::WithdrawSov(sub, use_b, amt) => {
                    let tok = if use_b { &f.token_b } else { &f.token_a };
                    let _ = client.try_withdraw_from_sub(&u64::from(sub), tok, &ext, &amt);
                }
                ModelOp::TransferSub(from_s, to_s, use_b, amt) => {
                    let tok = if use_b { &f.token_b } else { &f.token_a };
                    let _ = client.try_transfer_sub(&u64::from(from_s), &u64::from(to_s), tok, &amt);
                }
                ModelOp::SweepUnalloc(use_b, amt) => {
                    let tok = if use_b { &f.token_b } else { &f.token_a };
                    let _ = client.try_sweep_unallocated(tok, &ext, &amt);
                }
                ModelOp::Lockdown => {
                    client.activate_pq_only_mode();
                    expected_pq_only = true;
                }
                ModelOp::AdvanceDay => {
                    f.env.ledger().with_mut(|li| {
                        li.timestamp += 86_400;
                        li.sequence_number += 1;
                    });
                }
            }

            // Verify invariants after every single transition
            let sum_a: i128 = (0u64..4).map(|s| client.sub_balance(&s, &f.token_a)).sum();
            let sum_b: i128 = (0u64..4).map(|s| client.sub_balance(&s, &f.token_b)).sum();
            prop_assert_eq!(client.total_allocated(&f.token_a), sum_a);
            prop_assert_eq!(client.total_allocated(&f.token_b), sum_b);
            prop_assert!(sac_a.balance(&f.vault) >= sum_a);
            prop_assert!(sac_b.balance(&f.vault) >= sum_b);
            prop_assert!(client.sovereign_count() >= 1);
            if expected_pq_only {
                prop_assert!(client.pq_only_mode());
            }
        }
    }
}

fn sign_sovereign_pq_entry<P: MlDsaParams>(
    env: &Env,
    vault: &Address,
    sk: &MldsaSigningKey<P>,
    pk_hash: &BytesN<32>,
    inv: &SorobanAuthorizedInvocation,
    nonce: i64,
    ctx: &[u8],
) -> SorobanAuthorizationEntry {
    let exp = env.ledger().sequence() + 100;
    let payload = compute_auth_payload(env, vault, inv, nonce, exp);
    let pq_sig = sk
        .expanded_key()
        .sign_deterministic(&payload, ctx)
        .unwrap()
        .encode()
        .to_vec();
    build_signed_auth_entry(
        env,
        vault,
        inv.clone(),
        nonce,
        VaultSignature::SovereignMlDsa(pk_hash.clone(), Bytes::from_slice(env, &pq_sig)),
    )
}

fn sign_cold_witness_entry(
    env: &Env,
    vault: &Address,
    sk: &MldsaSigningKey<MlDsa87>,
    raw_pk: &[u8],
    inv: &SorobanAuthorizedInvocation,
    nonce: i64,
    ctx: &[u8],
) -> SorobanAuthorizationEntry {
    let exp = env.ledger().sequence() + 100;
    let payload = compute_auth_payload(env, vault, inv, nonce, exp);
    let sig_87 = sk
        .expanded_key()
        .sign_deterministic(&payload, ctx)
        .unwrap()
        .encode()
        .to_vec();
    build_signed_auth_entry(
        env,
        vault,
        inv.clone(),
        nonce,
        VaultSignature::ColdRecoveryWitness(
            PqScheme::MlDsa87,
            Bytes::from_slice(env, raw_pk),
            Bytes::from_slice(env, &sig_87),
        ),
    )
}

fn dummy_hybrid_sig(env: &Env, f: &Fixture) -> VaultSignature {
    let dummy_pq = Bytes::from_slice(env, &[0u8; 3309]);
    let dummy_ed = BytesN::from_array(env, &[0u8; 64]);
    VaultSignature::Hybrid(
        BytesN::from_array(env, &f.ed_pk),
        dummy_ed,
        f.pq65_hash.clone(),
        dummy_pq,
    )
}

#[test]
fn test_protocol30_budget_metering_all_auth_schemes() {
    let env_iso = Env::default();
    let msg = Bytes::from_slice(&env_iso, &[0x55u8; 32]);

    let (ed_sk, ed_pk) = gen_ed(71);
    let ed_pk_n = BytesN::from_array(&env_iso, &ed_pk);
    let ed_sig_n = BytesN::from_array(&env_iso, &ed_sk.sign(&[0x55u8; 32]).to_bytes());
    env_iso.cost_estimate().budget().reset_default();
    env_iso.crypto().ed25519_verify(&ed_pk_n, &msg, &ed_sig_n);
    let cpu_ed = env_iso.cost_estimate().budget().cpu_instruction_cost();
    let mem_ed = env_iso.cost_estimate().budget().memory_bytes_cost();

    let (sk44, pk44) = gen_mldsa::<MlDsa44>(72);
    let ctx44 = Bytes::from_slice(&env_iso, CTX_OPERATOR);
    let sig44 = sk44
        .expanded_key()
        .sign_deterministic(&[0x55u8; 32], CTX_OPERATOR)
        .unwrap()
        .encode()
        .to_vec();
    let pk44_n = BytesN::<1312>::try_from(&Bytes::from_slice(&env_iso, &pk44)).unwrap();
    let sig44_n = BytesN::<2420>::try_from(&Bytes::from_slice(&env_iso, &sig44)).unwrap();
    env_iso.cost_estimate().budget().reset_default();
    env_iso.crypto().ml_dsa_44_verify(&pk44_n, &msg, &sig44_n, &ctx44);
    let cpu_44 = env_iso.cost_estimate().budget().cpu_instruction_cost();
    let mem_44 = env_iso.cost_estimate().budget().memory_bytes_cost();

    let (sk65, pk65) = gen_mldsa::<MlDsa65>(73);
    let ctx65 = Bytes::from_slice(&env_iso, CTX_SOVEREIGN);
    let sig65 = sk65
        .expanded_key()
        .sign_deterministic(&[0x55u8; 32], CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    let pk65_n = BytesN::<1952>::try_from(&Bytes::from_slice(&env_iso, &pk65)).unwrap();
    let sig65_n = BytesN::<3309>::try_from(&Bytes::from_slice(&env_iso, &sig65)).unwrap();
    env_iso.cost_estimate().budget().reset_default();
    env_iso.crypto().ml_dsa_65_verify(&pk65_n, &msg, &sig65_n, &ctx65);
    let cpu_65 = env_iso.cost_estimate().budget().cpu_instruction_cost();
    let mem_65 = env_iso.cost_estimate().budget().memory_bytes_cost();

    let (sk87, pk87) = gen_mldsa::<MlDsa87>(74);
    let ctx87 = Bytes::from_slice(&env_iso, CTX_COLD_RECOVERY);
    let sig87 = sk87
        .expanded_key()
        .sign_deterministic(&[0x55u8; 32], CTX_COLD_RECOVERY)
        .unwrap()
        .encode()
        .to_vec();
    let pk87_n = BytesN::<2592>::try_from(&Bytes::from_slice(&env_iso, &pk87)).unwrap();
    let sig87_n = BytesN::<4627>::try_from(&Bytes::from_slice(&env_iso, &sig87)).unwrap();
    env_iso.cost_estimate().budget().reset_default();
    env_iso.crypto().ml_dsa_87_verify(&pk87_n, &msg, &sig87_n, &ctx87);
    let cpu_87 = env_iso.cost_estimate().budget().cpu_instruction_cost();
    let mem_87 = env_iso.cost_estimate().budget().memory_bytes_cost();

    assert!(cpu_ed > 0 && cpu_ed < cpu_44 && cpu_44 < cpu_65 && cpu_65 < cpu_87);
    assert!(cpu_65 < 4_000_000);

    // End-to-end vault metering across all 5 VaultSignature variants
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &2_000);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_a, &2_000);

    let (op_ed_sk, op_ed_pk) = gen_ed(81);
    let (op_pq_sk, op_pq_pk) = gen_mldsa::<MlDsa44>(82);
    let op_ed_id = client.set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &op_ed_pk));
    let op_pq_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pq_pk));
    let valid_until = 1_765_728_000_u64 + 100_000;
    client.set_operator_policy(&op_ed_id, &f.token_a, &100, &500, &valid_until);
    client.set_operator_policy(&op_pq_id, &f.token_a, &100, &500, &valid_until);

    let to_ext = MuxedAddress::from(recipient);
    let w_inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            to_ext.clone().into_val(&f.env),
            50_i128.into_val(&f.env),
        ],
        std::vec![],
    );

    // 1. OperatorEd25519
    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    let p_op_ed = compute_auth_payload(&f.env, &f.vault, &w_inv, 1, f.env.ledger().sequence() + 100);
    let s_op_ed = op_ed_sk.sign(&p_op_ed).to_bytes();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        w_inv.clone(),
        1,
        VaultSignature::OperatorEd25519(op_ed_id, BytesN::from_array(&f.env, &s_op_ed)),
    )]);
    f.env.cost_estimate().budget().reset_default();
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &50);
    let cpu_op_ed = f.env.cost_estimate().budget().cpu_instruction_cost();
    let mem_op_ed = f.env.cost_estimate().budget().memory_bytes_cost();

    // 2. OperatorMlDsa44
    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    let p_op_44 = compute_auth_payload(&f.env, &f.vault, &w_inv, 2, f.env.ledger().sequence() + 100);
    let s_op_44 = op_pq_sk
        .expanded_key()
        .sign_deterministic(&p_op_44, CTX_OPERATOR)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        w_inv.clone(),
        2,
        VaultSignature::OperatorMlDsa44(op_pq_id, Bytes::from_slice(&f.env, &s_op_44)),
    )]);
    f.env.cost_estimate().budget().reset_default();
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &50);
    let cpu_op_44 = f.env.cost_estimate().budget().cpu_instruction_cost();
    let mem_op_44 = f.env.cost_estimate().budget().memory_bytes_cost();

    // 3. Hybrid AND (Ed25519 + ML-DSA-65)
    f.env.set_auths(&[sign_hybrid(&f, &w_inv, 3, CTX_SOVEREIGN)]);
    f.env.cost_estimate().budget().reset_default();
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &50);
    let cpu_hybrid = f.env.cost_estimate().budget().cpu_instruction_cost();
    let mem_hybrid = f.env.cost_estimate().budget().memory_bytes_cost();

    // Engage Q-Day Lockdown (excluded from scheme metering)
    let lock_inv =
        make_contract_invocation(&f.env, &f.vault, "activate_pq_only_mode", std::vec![], std::vec![]);
    f.env.set_auths(&[sign_hybrid(&f, &lock_inv, 4, CTX_SOVEREIGN)]);
    client.activate_pq_only_mode();

    // 4. Pure SovereignMlDsa(ML-DSA-65)
    f.env.set_auths(&[sign_sovereign_pq_entry(
        &f.env,
        &f.vault,
        &f.pq65_sk,
        &f.pq65_hash,
        &w_inv,
        5,
        CTX_SOVEREIGN,
    )]);
    f.env.cost_estimate().budget().reset_default();
    client.withdraw_from_sub(&1, &f.token_a, &to_ext, &50);
    let cpu_sov_65 = f.env.cost_estimate().budget().cpu_instruction_cost();
    let mem_sov_65 = f.env.cost_estimate().budget().memory_bytes_cost();

    // 5. ColdRecoveryWitness(ML-DSA-87)
    let (_, next_pq_pk) = gen_mldsa::<MlDsa65>(83);
    let next_pq_bytes = Bytes::from_slice(&f.env, &next_pq_pk);
    let rec_inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "execute_cold_recovery",
        std::vec![
            Option::<BytesN<32>>::None.into_val(&f.env),
            PqScheme::MlDsa65.into_val(&f.env),
            next_pq_bytes.clone().into_val(&f.env),
            Option::<BytesN<32>>::None.into_val(&f.env),
            false.into_val(&f.env),
        ],
        std::vec![],
    );
    f.env.set_auths(&[sign_cold_witness_entry(
        &f.env,
        &f.vault,
        &f.cold87_sk,
        &f.cold87_pk,
        &rec_inv,
        6,
        CTX_COLD_RECOVERY,
    )]);
    f.env.cost_estimate().budget().reset_default();
    client.execute_cold_recovery(&None, &PqScheme::MlDsa65, &next_pq_bytes, &None, &false);
    let cpu_cold_87 = f.env.cost_estimate().budget().cpu_instruction_cost();
    let mem_cold_87 = f.env.cost_estimate().budget().memory_bytes_cost();

    std::println!(
        "ISO verify CPU/Mem -> Ed25519: {cpu_ed}/{mem_ed}, ML-DSA-44: {cpu_44}/{mem_44}, ML-DSA-65: {cpu_65}/{mem_65}, ML-DSA-87: {cpu_87}/{mem_87}"
    );
    std::println!(
        "E2E Vault CPU/Mem -> OpEd25519: {cpu_op_ed}/{mem_op_ed}, OpMlDsa44: {cpu_op_44}/{mem_op_44}, Hybrid: {cpu_hybrid}/{mem_hybrid}, SovMlDsa65: {cpu_sov_65}/{mem_sov_65}, Cold87: {cpu_cold_87}/{mem_cold_87}"
    );

    assert!(cpu_op_ed < cpu_op_44);
    assert!(cpu_sov_65 < cpu_hybrid);
    for c in [cpu_op_ed, cpu_op_44, cpu_hybrid, cpu_sov_65, cpu_cold_87] {
        assert!(c > 0 && c < 15_000_000);
    }
}

#[test]
#[should_panic(expected = "Error(Contract, #39)")]
fn test_constructor_rejects_zero_cold_recovery_hash() {
    let env = Env::default();
    let (_, ed_pk) = gen_ed(6);
    let (_, pq_pk) = gen_mldsa::<MlDsa65>(6);
    env.register(
        Mux204,
        (
            BytesN::from_array(&env, &ed_pk),
            PqScheme::MlDsa65,
            Bytes::from_slice(&env, &pq_pk),
            BytesN::from_array(&env, &[0u8; 32]),
            Option::<Address>::None,
        ),
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #28)")]
fn test_constructor_rejects_invalid_pq_pk_length() {
    let env = Env::default();
    let (_, ed_pk) = gen_ed(7);
    env.register(
        Mux204,
        (
            BytesN::from_array(&env, &ed_pk),
            PqScheme::MlDsa65,
            Bytes::from_slice(&env, &[7u8; 32]),
            sha256_bytes(&env, b"cold"),
            Option::<Address>::None,
        ),
    );
}

#[test]
fn test_sovereign_self_lockout_protection_and_multi_scheme_rotation() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = MuxedAddress::from(Address::generate(&f.env));
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 5), &f.token_a, &500);

    // Self-lockout guards and nonexistent signer checks
    assert_eq!(
        client.try_remove_sovereign_pq(&f.pq65_hash),
        Err(Ok(Error::CannotRemoveLastSovereign))
    );
    assert_eq!(
        client.try_remove_sovereign_pq(&sha256_bytes(&f.env, b"missing")),
        Err(Ok(Error::InvalidSigner))
    );
    assert_eq!(
        client.try_remove_sovereign_ed25519(&BytesN::from_array(&f.env, &f.ed_pk)),
        Err(Ok(Error::CannotRemoveLastSovereign))
    );
    assert_eq!(
        client.try_remove_sovereign_ed25519(&BytesN::from_array(&f.env, &[0x44u8; 32])),
        Err(Ok(Error::InvalidSigner))
    );

    // Add ML-DSA-44 and ML-DSA-87 sovereign signers
    let (sk44, pk44) = gen_mldsa::<MlDsa44>(41);
    let (sk87, pk87) = gen_mldsa::<MlDsa87>(42);
    let h44 = client.add_sovereign_pq(&PqScheme::MlDsa44, &Bytes::from_slice(&f.env, &pk44));
    assert_eq!(client.sovereign_count(), 2);
    let h87 = client.add_sovereign_pq(&PqScheme::MlDsa87, &Bytes::from_slice(&f.env, &pk87));
    assert_eq!(client.sovereign_count(), 3);

    // Safe to remove original ML-DSA-65 sovereign once backups exist
    client.remove_sovereign_pq(&f.pq65_hash);
    assert_eq!(client.sovereign_count(), 2);

    // Engage lockdown, then removing the final classical Ed25519 key succeeds
    client.activate_pq_only_mode();
    client.remove_sovereign_ed25519(&BytesN::from_array(&f.env, &f.ed_pk));

    // Authorize real withdrawals with ML-DSA-44 and ML-DSA-87 sovereign keys
    f.env.set_auths(&[]);
    let inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            5_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            recipient.clone().into_val(&f.env),
            100_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    f.env.set_auths(&[sign_sovereign_pq_entry(
        &f.env,
        &f.vault,
        &sk44,
        &h44,
        &inv,
        1,
        CTX_SOVEREIGN,
    )]);
    client.withdraw_from_sub(&5, &f.token_a, &recipient, &100);

    f.env.set_auths(&[sign_sovereign_pq_entry(
        &f.env,
        &f.vault,
        &sk87,
        &h87,
        &inv,
        2,
        CTX_SOVEREIGN,
    )]);
    client.withdraw_from_sub(&5, &f.token_a, &recipient, &100);
    assert_eq!(client.sub_balance(&5, &f.token_a), 300);
}

#[test]
fn test_transfer_sub_and_reallocate_sub_guards() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 10), &f.token_a, &500);

    client.transfer_sub(&10, &20, &f.token_a, &150);
    client.reallocate_sub(&20, &30, &f.token_a, &50);
    assert_eq!(client.sub_balance(&10, &f.token_a), 350);
    assert_eq!(client.sub_balance(&20, &f.token_a), 100);
    assert_eq!(client.sub_balance(&30, &f.token_a), 50);
    assert_eq!(client.total_allocated(&f.token_a), 500);
    assert_eq!(TokenClient::new(&f.env, &f.token_a).balance(&f.vault), 500);

    let fake_tok = f.env.register(DummyContract, ());
    for res in [
        client.try_transfer_sub(&10, &10, &f.token_a, &10),
        client.try_reallocate_sub(&20, &20, &f.token_a, &10),
    ] {
        assert_eq!(res, Err(Ok(Error::SameSubAccount)));
    }
    for res in [
        client.try_transfer_sub(&10, &20, &f.token_a, &0),
        client.try_transfer_sub(&10, &20, &f.token_a, &-10),
        client.try_reallocate_sub(&20, &30, &f.token_a, &0),
        client.try_reallocate_sub(&20, &30, &f.token_a, &-10),
    ] {
        assert_eq!(res, Err(Ok(Error::InvalidAmount)));
    }
    for res in [
        client.try_transfer_sub(&20, &30, &f.token_a, &101),
        client.try_reallocate_sub(&30, &10, &f.token_a, &51),
    ] {
        assert_eq!(res, Err(Ok(Error::InsufficientSubBalance)));
    }
    for res in [
        client.try_transfer_sub(&10, &20, &fake_tok, &1),
        client.try_reallocate_sub(&10, &20, &fake_tok, &1),
    ] {
        assert_eq!(res, Err(Ok(Error::UnsupportedToken)));
    }

    // Operators cannot invoke transfer_sub or reallocate_sub
    let (_, op_ed_pk) = gen_ed(50);
    let (_, op_pq_pk) = gen_mldsa::<MlDsa44>(51);
    let op_ed_id = client.set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &op_ed_pk));
    let op_pq_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pq_pk));
    for fn_name in ["transfer_sub", "reallocate_sub"] {
        let ctx = vec![
            &f.env,
            Context::Contract(ContractContext {
                contract: f.vault.clone(),
                fn_name: Symbol::new(&f.env, fn_name),
                args: vec![
                    &f.env,
                    10_u64.into_val(&f.env),
                    20_u64.into_val(&f.env),
                    f.token_a.into_val(&f.env),
                    10_i128.into_val(&f.env),
                ],
            }),
        ];
        assert_eq!(
            check_auth_direct(
                &f.env,
                &f.vault,
                [0x11; 32],
                VaultSignature::OperatorEd25519(op_ed_id.clone(), BytesN::from_array(&f.env, &[0u8; 64])),
                ctx.clone()
            ),
            Err(Error::UnauthorizedContext)
        );
        assert_eq!(
            check_auth_direct(
                &f.env,
                &f.vault,
                [0x11; 32],
                VaultSignature::OperatorMlDsa44(op_pq_id.clone(), Bytes::from_slice(&f.env, &[0u8; 2420])),
                ctx
            ),
            Err(Error::UnauthorizedContext)
        );
    }
}

#[test]
fn test_sweep_unallocated_surplus_bounds_and_self_target_guard() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let sac = TokenClient::new(&f.env, &f.token_a);
    let customer = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    let ext_to = MuxedAddress::from(recipient.clone());
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &1_000);

    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_a, &300);
    sac.transfer(&customer, MuxedAddress::new(f.vault.clone(), 1), &200);
    assert_eq!(client.unallocated_balance(&f.token_a), 200);

    assert_eq!(
        client.try_sweep_unallocated(&f.token_a, &ext_to, &0),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_sweep_unallocated(&f.token_a, &ext_to, &-1),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_sweep_unallocated(&f.token_a, &ext_to, &201),
        Err(Ok(Error::InsolventPool))
    );
    assert_eq!(
        client.try_sweep_unallocated(&f.token_a, MuxedAddress::new(f.vault.clone(), 2), &50),
        Err(Ok(Error::SelfTransferNotAllowed))
    );
    let fake_tok = f.env.register(DummyContract, ());
    assert_eq!(
        client.try_sweep_unallocated(&fake_tok, &ext_to, &10),
        Err(Ok(Error::UnsupportedToken))
    );

    client.sweep_unallocated(&f.token_a, &ext_to, &150);
    assert_eq!(client.unallocated_balance(&f.token_a), 50);
    assert_eq!(client.sub_balance(&1, &f.token_a), 300);
    assert_eq!(sac.balance(&recipient), 150);

    let (_, op_pq_pk) = gen_mldsa::<MlDsa44>(52);
    let op_pq_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pq_pk));
    let ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.vault.clone(),
            fn_name: Symbol::new(&f.env, "sweep_unallocated"),
            args: vec![
                &f.env,
                f.token_a.into_val(&f.env),
                ext_to.into_val(&f.env),
                50_i128.into_val(&f.env),
            ],
        }),
    ];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x12; 32],
            VaultSignature::OperatorMlDsa44(op_pq_id, Bytes::from_slice(&f.env, &[0u8; 2420])),
            ctx
        ),
        Err(Error::UnauthorizedContext)
    );
}

#[test]
fn test_cold_rotation_matured_7d_execution_and_new_witness_auth() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);

    let (cold2_sk, cold2_pk) = gen_mldsa::<MlDsa87>(44);
    let cold2_hash = sha256_bytes(&f.env, &cold2_pk);
    client.propose_cold_rotation(&cold2_hash);

    f.env.ledger().with_mut(|li| li.timestamp += 604_799);
    assert_eq!(
        client.try_execute_cold_rotation(),
        Err(Ok(Error::ColdRotationTimelocked))
    );

    f.env.ledger().with_mut(|li| li.timestamp += 1);
    client.execute_cold_rotation();
    assert_eq!(
        client.try_execute_cold_rotation(),
        Err(Ok(Error::ColdRotationNotPending))
    );

    // Old cold key fails hash check
    let (_, new_pq_pk) = gen_mldsa::<MlDsa65>(45);
    let new_pq_bytes = Bytes::from_slice(&f.env, &new_pq_pk);
    let rec_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.vault.clone(),
            fn_name: Symbol::new(&f.env, "execute_cold_recovery"),
            args: vec![&f.env],
        }),
    ];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x33; 32],
            VaultSignature::ColdRecoveryWitness(
                PqScheme::MlDsa87,
                Bytes::from_slice(&f.env, &f.cold87_pk),
                Bytes::from_slice(&f.env, &[0u8; 4627]),
            ),
            rec_ctx
        ),
        Err(Error::InvalidColdHash)
    );

    // Rotated cold2 authenticates real execute_cold_recovery
    f.env.set_auths(&[]);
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
    f.env.set_auths(&[sign_cold_witness_entry(
        &f.env,
        &f.vault,
        &cold2_sk,
        &cold2_pk,
        &inv_rec,
        88,
        CTX_COLD_RECOVERY,
    )]);
    client.execute_cold_recovery(&None, &PqScheme::MlDsa65, &new_pq_bytes, &None, &true);
    assert_eq!(client.signer_epoch(), 1);
    assert!(client.pq_only_mode());
}

#[test]
fn test_cold_recovery_witness_activate_pq_lockdown_and_adversarial_guards() {
    let f = setup();
    let client = Mux204Client::new(&f.env, &f.vault);

    let lock_c = Context::Contract(ContractContext {
        contract: f.vault.clone(),
        fn_name: Symbol::new(&f.env, "activate_pq_only_mode"),
        args: vec![&f.env],
    });
    let two_ctx = vec![&f.env, lock_c.clone(), lock_c];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x21; 32],
            VaultSignature::ColdRecoveryWitness(
                PqScheme::MlDsa87,
                Bytes::from_slice(&f.env, &f.cold87_pk),
                Bytes::from_slice(&f.env, &[0u8; 4627]),
            ),
            two_ctx
        ),
        Err(Error::UnauthorizedContext)
    );

    let (_, other_cold_pk) = gen_mldsa::<MlDsa87>(46);
    let one_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.vault.clone(),
            fn_name: Symbol::new(&f.env, "activate_pq_only_mode"),
            args: vec![&f.env],
        }),
    ];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x21; 32],
            VaultSignature::ColdRecoveryWitness(
                PqScheme::MlDsa87,
                Bytes::from_slice(&f.env, &other_cold_pk),
                Bytes::from_slice(&f.env, &[0u8; 4627]),
            ),
            one_ctx.clone()
        ),
        Err(Error::InvalidColdHash)
    );
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x21; 32],
            VaultSignature::ColdRecoveryWitness(
                PqScheme::MlDsa87,
                Bytes::from_slice(&f.env, &[9u8; 32]),
                Bytes::from_slice(&f.env, &[0u8; 4627]),
            ),
            one_ctx.clone()
        ),
        Err(Error::InvalidKeyLength)
    );
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x21; 32],
            VaultSignature::ColdRecoveryWitness(
                PqScheme::MlDsa87,
                Bytes::from_slice(&f.env, &f.cold87_pk),
                Bytes::from_slice(&f.env, &[0u8; 10]),
            ),
            one_ctx
        ),
        Err(Error::InvalidSigLength)
    );

    // Wrong FIPS 204 context rejected cleanly
    let lock_inv =
        make_contract_invocation(&f.env, &f.vault, "activate_pq_only_mode", std::vec![], std::vec![]);
    f.env.set_auths(&[sign_cold_witness_entry(
        &f.env,
        &f.vault,
        &f.cold87_sk,
        &f.cold87_pk,
        &lock_inv,
        1,
        CTX_SOVEREIGN,
    )]);
    assert!(client.try_activate_pq_only_mode().is_err());
    assert!(!client.pq_only_mode());

    // Authentic witness activates Q-Day lockdown
    f.env.set_auths(&[sign_cold_witness_entry(
        &f.env,
        &f.vault,
        &f.cold87_sk,
        &f.cold87_pk,
        &lock_inv,
        2,
        CTX_COLD_RECOVERY,
    )]);
    client.activate_pq_only_mode();
    assert!(client.pq_only_mode());

    // Pre-lockdown recovery guards on fresh fixture
    let f2 = setup();
    f2.env.mock_all_auths();
    let c2 = Mux204Client::new(&f2.env, &f2.vault);
    let (_, fresh_pq_pk) = gen_mldsa::<MlDsa65>(47);
    let fresh_pq = Bytes::from_slice(&f2.env, &fresh_pq_pk);
    assert_eq!(
        c2.try_execute_cold_recovery(&None, &PqScheme::MlDsa65, &fresh_pq, &None, &false),
        Err(Ok(Error::SovereignRequired))
    );
    assert_eq!(
        c2.try_execute_cold_recovery(
            &Some(BytesN::from_array(&f2.env, &[0u8; 32])),
            &PqScheme::MlDsa65,
            &fresh_pq,
            &None,
            &false
        ),
        Err(Ok(Error::ZeroKeyOrHashNotAllowed))
    );
    assert_eq!(
        c2.try_execute_cold_recovery(
            &Some(BytesN::from_array(&f2.env, &[5u8; 32])),
            &PqScheme::MlDsa65,
            &fresh_pq,
            &Some(BytesN::from_array(&f2.env, &[0u8; 32])),
            &false
        ),
        Err(Ok(Error::ZeroKeyOrHashNotAllowed))
    );
}

#[test]
fn test_operator_expiration_scheme_mismatch_and_self_transfer_in_check_auth() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = MuxedAddress::from(Address::generate(&f.env));
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_a, &500);

    let (_, op_ed_pk) = gen_ed(61);
    let (op_pq_sk, op_pq_pk) = gen_mldsa::<MlDsa44>(62);
    let op_ed_id = client.set_operator(&OperatorScheme::Ed25519, &Bytes::from_slice(&f.env, &op_ed_pk));
    let op_pq_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pq_pk));
    let valid_until = 1_765_728_000_u64 + 500;

    assert_eq!(
        client.try_set_operator_policy(&op_pq_id, &f.token_a, &-1, &100, &valid_until),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_set_operator_policy(&op_pq_id, &f.token_a, &10, &-1, &valid_until),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_set_operator_policy(
            &sha256_bytes(&f.env, b"unknown-op"),
            &f.token_a,
            &10,
            &100,
            &valid_until
        ),
        Err(Ok(Error::InvalidSigner))
    );

    client.set_operator_policy(&op_pq_id, &f.token_a, &50, &200, &valid_until);
    client.set_operator_policy(&op_ed_id, &f.token_a, &50, &200, &valid_until);

    let ext_ctx = vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_a, &recipient, 10)];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x15; 32],
            VaultSignature::OperatorMlDsa44(op_ed_id, Bytes::from_slice(&f.env, &[0u8; 2420])),
            ext_ctx.clone()
        ),
        Err(Error::InvalidSigner)
    );
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x15; 32],
            VaultSignature::OperatorEd25519(op_pq_id.clone(), BytesN::from_array(&f.env, &[0u8; 64])),
            ext_ctx.clone()
        ),
        Err(Error::InvalidSigner)
    );

    let self_to = MuxedAddress::new(f.vault.clone(), 5);
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x15; 32],
            VaultSignature::OperatorMlDsa44(op_pq_id.clone(), Bytes::from_slice(&f.env, &[0u8; 2420])),
            vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_a, &self_to, 10)]
        ),
        Err(Error::SelfTransferNotAllowed)
    );
    assert_eq!(client.operator_spent(&op_pq_id, &f.token_a).spent, 0);

    // At timestamp == valid_until withdrawal still succeeds; at valid_until + 1 fails OperatorExpired
    f.env.ledger().with_mut(|li| {
        li.timestamp = valid_until;
        li.sequence_number += 1;
    });
    f.env.set_auths(&[]);
    let inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            recipient.clone().into_val(&f.env),
            25_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    let p_ok = compute_auth_payload(&f.env, &f.vault, &inv, 1, f.env.ledger().sequence() + 100);
    let sig_ok = op_pq_sk
        .expanded_key()
        .sign_deterministic(&p_ok, CTX_OPERATOR)
        .unwrap()
        .encode()
        .to_vec();
    f.env.set_auths(&[build_signed_auth_entry(
        &f.env,
        &f.vault,
        inv,
        1,
        VaultSignature::OperatorMlDsa44(op_pq_id.clone(), Bytes::from_slice(&f.env, &sig_ok)),
    )]);
    client.withdraw_from_sub(&1, &f.token_a, &recipient, &25);

    f.env.ledger().with_mut(|li| {
        li.timestamp = valid_until + 1;
        li.sequence_number += 1;
    });
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x16; 32],
            VaultSignature::OperatorMlDsa44(op_pq_id, Bytes::from_slice(&f.env, &[0u8; 2420])),
            ext_ctx
        ),
        Err(Error::OperatorExpired)
    );
}

#[test]
fn test_operator_mldsa44_domain_separation_and_independent_multi_asset_caps() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = MuxedAddress::from(Address::generate(&f.env));
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);
    StellarAssetClient::new(&f.env, &f.token_b).mint(&customer, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_a, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_b, &500);

    let (op_sk, op_pk) = gen_mldsa::<MlDsa44>(65);
    let op_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pk));
    let valid_until = 1_765_728_000_u64 + 300_000;
    client.set_operator_policy(&op_id, &f.token_a, &50, &80, &valid_until);
    client.set_operator_policy(&op_id, &f.token_b, &100, &150, &valid_until);

    let mut nonce = 1_i64;
    let exec_op = |tok: &Address, amt: i128, ctx: &[u8], n: i64| {
        let inv = make_contract_invocation(
            &f.env,
            &f.vault,
            "withdraw_from_sub",
            std::vec![
                1_u64.into_val(&f.env),
                tok.into_val(&f.env),
                recipient.clone().into_val(&f.env),
                amt.into_val(&f.env),
            ],
            std::vec![],
        );
        let p = compute_auth_payload(&f.env, &f.vault, &inv, n, f.env.ledger().sequence() + 100);
        let sig = op_sk
            .expanded_key()
            .sign_deterministic(&p, ctx)
            .unwrap()
            .encode()
            .to_vec();
        f.env.set_auths(&[build_signed_auth_entry(
            &f.env,
            &f.vault,
            inv,
            n,
            VaultSignature::OperatorMlDsa44(op_id.clone(), Bytes::from_slice(&f.env, &sig)),
        )]);
    };

    f.env.set_auths(&[]);
    exec_op(&f.token_a, 50, CTX_OPERATOR, nonce);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &recipient, &50);

    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    exec_op(&f.token_a, 30, CTX_OPERATOR, nonce);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_a, &recipient, &30);
    assert_eq!(client.operator_spent(&op_id, &f.token_a).spent, 80);

    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x17; 32],
            VaultSignature::OperatorMlDsa44(op_id.clone(), Bytes::from_slice(&f.env, &[0u8; 2420])),
            vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_a, &recipient, 1)]
        ),
        Err(Error::DailyCapExceeded)
    );

    // Token B cap is completely isolated
    exec_op(&f.token_b, 100, CTX_OPERATOR, nonce);
    nonce += 1;
    client.withdraw_from_sub(&1, &f.token_b, &recipient, &100);
    assert_eq!(client.operator_spent(&op_id, &f.token_b).spent, 100);

    // Wrong domain context fails cleanly without mutating Token B spend window
    f.env.ledger().with_mut(|li| li.sequence_number += 1);
    exec_op(&f.token_b, 10, CTX_SOVEREIGN, nonce);
    nonce += 1;
    assert!(client.try_withdraw_from_sub(&1, &f.token_b, &recipient, &10).is_err());
    assert_eq!(client.operator_spent(&op_id, &f.token_b).spent, 100);

    // Advancing 24h resets Token A daily window
    f.env.ledger().with_mut(|li| {
        li.timestamp += 86_400;
        li.sequence_number += 1;
    });
    exec_op(&f.token_a, 50, CTX_OPERATOR, nonce);
    client.withdraw_from_sub(&1, &f.token_a, &recipient, &50);
    assert_eq!(client.sub_balance(&1, &f.token_a), 370);
}

#[test]
fn test_check_auth_blocks_empty_create_contract_and_external_approve_contexts() {
    let f = setup();
    let sig = dummy_hybrid_sig(&f.env, &f);

    // Empty contexts
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x01; 32], sig.clone(), vec![&f.env]),
        Err(Error::UnauthorizedContext)
    );

    // CreateContractHostFn context
    let create_ctx = vec![
        &f.env,
        Context::CreateContractHostFn(CreateContractHostFnContext {
            executable: ContractExecutable::Wasm(sha256_bytes(&f.env, b"wasm")),
            salt: BytesN::from_array(&f.env, &[1u8; 32]),
        }),
    ];
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x02; 32], sig.clone(), create_ctx),
        Err(Error::DirectExternalCallForbidden)
    );

    // External DummyContract::ping
    let dummy = f.env.register(DummyContract, ());
    let dummy_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: dummy,
            fn_name: Symbol::new(&f.env, "ping"),
            args: vec![&f.env, f.vault.clone().into_val(&f.env)],
        }),
    ];
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x03; 32], sig.clone(), dummy_ctx),
        Err(Error::DirectExternalCallForbidden)
    );

    // External SAC.approve
    let attacker = Address::generate(&f.env);
    let approve_ctx = vec![
        &f.env,
        Context::Contract(ContractContext {
            contract: f.token_a.clone(),
            fn_name: Symbol::new(&f.env, "approve"),
            args: vec![
                &f.env,
                f.vault.clone().into_val(&f.env),
                attacker.into_val(&f.env),
                100_i128.into_val(&f.env),
                9_999_u32.into_val(&f.env),
            ],
        }),
    ];
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, [0x04; 32], sig.clone(), approve_ctx),
        Err(Error::DirectExternalCallForbidden)
    );

    // Non-sovereign self-contract entrypoints blocked
    for fn_name in ["deposit_muxed", "nonexistent_fn"] {
        let bad_self = vec![
            &f.env,
            Context::Contract(ContractContext {
                contract: f.vault.clone(),
                fn_name: Symbol::new(&f.env, fn_name),
                args: vec![&f.env],
            }),
        ];
        assert_eq!(
            check_auth_direct(&f.env, &f.vault, [0x05; 32], sig.clone(), bad_self),
            Err(Error::UnauthorizedContext)
        );
    }
}

#[test]
fn test_check_auth_rejects_bad_lengths_and_wrong_domain_contexts_post_lockdown() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = MuxedAddress::from(Address::generate(&f.env));
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 1), &f.token_a, &500);

    let (_, op_pq_pk) = gen_mldsa::<MlDsa44>(68);
    let op_pq_id = client.set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &op_pq_pk));
    client.set_operator_policy(&op_pq_id, &f.token_a, &50, &100, &(1_765_728_000 + 10_000));

    // Invalid key lengths in setters
    assert_eq!(
        client.try_add_sovereign_pq(&PqScheme::MlDsa44, &Bytes::from_slice(&f.env, &[1u8; 32])),
        Err(Ok(Error::InvalidKeyLength))
    );
    assert_eq!(
        client.try_add_sovereign_pq(&PqScheme::MlDsa65, &Bytes::from_slice(&f.env, &[1u8; 1312])),
        Err(Ok(Error::InvalidKeyLength))
    );
    assert_eq!(
        client.try_add_sovereign_pq(&PqScheme::MlDsa87, &Bytes::from_slice(&f.env, &[1u8; 1952])),
        Err(Ok(Error::InvalidKeyLength))
    );
    assert_eq!(
        client.try_set_operator(&OperatorScheme::MlDsa44, &Bytes::from_slice(&f.env, &[1u8; 32])),
        Err(Ok(Error::InvalidKeyLength))
    );

    client.activate_pq_only_mode();

    let w_ctx = vec![&f.env, withdraw_context(&f.env, &f.vault, 1, &f.token_a, &recipient, 10)];
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x31; 32],
            dummy_hybrid_sig(&f.env, &f),
            w_ctx.clone()
        ),
        Err(Error::PqOnlyModeActive)
    );
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x31; 32],
            VaultSignature::SovereignMlDsa(f.pq65_hash.clone(), Bytes::from_slice(&f.env, &[0u8; 100])),
            w_ctx.clone()
        ),
        Err(Error::InvalidSigLength)
    );
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            [0x31; 32],
            VaultSignature::OperatorMlDsa44(op_pq_id, Bytes::from_slice(&f.env, &[0u8; 100])),
            w_ctx
        ),
        Err(Error::InvalidSigLength)
    );

    // Wrong FIPS 204 domain contexts on SovereignMlDsa rejected cleanly
    f.env.set_auths(&[]);
    let inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "withdraw_from_sub",
        std::vec![
            1_u64.into_val(&f.env),
            f.token_a.into_val(&f.env),
            recipient.clone().into_val(&f.env),
            10_i128.into_val(&f.env),
        ],
        std::vec![],
    );
    for wrong_ctx in [CTX_OPERATOR, CTX_COLD_RECOVERY] {
        f.env.set_auths(&[sign_sovereign_pq_entry(
            &f.env,
            &f.vault,
            &f.pq65_sk,
            &f.pq65_hash,
            &inv,
            10,
            wrong_ctx,
        )]);
        assert!(client.try_withdraw_from_sub(&1, &f.token_a, &recipient, &10).is_err());
    }
    assert_eq!(client.sub_balance(&1, &f.token_a), 500);
}

#[test]
fn test_post_lockdown_sovereign_pq_reconcile_and_attribute_input_guards() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &500);

    let ref_h = sha256_bytes(&f.env, b"attr-guard");
    assert_eq!(
        client.try_attribute_unallocated(&f.token_a, &77, &0, &ref_h),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_attribute_unallocated(&f.token_a, &77, &-5, &ref_h),
        Err(Ok(Error::InvalidAmount))
    );
    let fake_tok = f.env.register(DummyContract, ());
    assert_eq!(
        client.try_attribute_unallocated(&fake_tok, &77, &10, &ref_h),
        Err(Ok(Error::UnsupportedToken))
    );

    client.activate_pq_only_mode();
    client.set_reconciler(&None);
    TokenClient::new(&f.env, &f.token_a).transfer(&customer, MuxedAddress::new(f.vault.clone(), 77), &250);

    // Clear mock_all_auths and reconcile using SovereignMlDsa(MlDsa65)
    f.env.set_auths(&[]);
    let attr_inv = make_contract_invocation(
        &f.env,
        &f.vault,
        "attribute_unallocated",
        std::vec![
            f.token_a.into_val(&f.env),
            77_u64.into_val(&f.env),
            250_i128.into_val(&f.env),
            ref_h.clone().into_val(&f.env),
        ],
        std::vec![],
    );
    f.env.set_auths(&[sign_sovereign_pq_entry(
        &f.env,
        &f.vault,
        &f.pq65_sk,
        &f.pq65_hash,
        &attr_inv,
        1,
        CTX_SOVEREIGN,
    )]);
    client.attribute_unallocated(&f.token_a, &77, &250, &ref_h);
    assert_eq!(client.sub_balance(&77, &f.token_a), 250);
    assert_eq!(client.unallocated_balance(&f.token_a), 0);
}

#[test]
fn test_withdraw_and_clawback_boundary_guards() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);
    let customer = Address::generate(&f.env);
    let recipient = MuxedAddress::from(Address::generate(&f.env));
    StellarAssetClient::new(&f.env, &f.token_a).mint(&customer, &100);
    client.deposit_muxed(&customer, MuxedAddress::new(f.vault.clone(), 10), &f.token_a, &100);

    let fake_tok = f.env.register(DummyContract, ());
    assert_eq!(
        client.try_withdraw_from_sub(&10, &f.token_a, &recipient, &0),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_withdraw_from_sub(&10, &f.token_a, &recipient, &-1),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_withdraw_from_sub(&10, &f.token_a, &recipient, &101),
        Err(Ok(Error::InsufficientSubBalance))
    );
    assert_eq!(
        client.try_withdraw_from_sub(&10, &fake_tok, &recipient, &1),
        Err(Ok(Error::UnsupportedToken))
    );

    StellarAssetClient::new(&f.env, &f.token_a).clawback(&f.vault, &80);
    client.transfer_sub(&10, &20, &f.token_a, &40);

    assert_eq!(
        client.try_reconcile_clawback(&f.token_a, &20, &0),
        Err(Ok(Error::InvalidAmount))
    );
    assert_eq!(
        client.try_reconcile_clawback(&fake_tok, &20, &1),
        Err(Ok(Error::UnsupportedToken))
    );
    // 50 <= deficit (80) but exceeds sub #20 balance (40)
    assert_eq!(
        client.try_reconcile_clawback(&f.token_a, &20, &50),
        Err(Ok(Error::InsufficientSubBalance))
    );

    client.reconcile_clawback(&f.token_a, &20, &40);
    client.reconcile_clawback(&f.token_a, &10, &40);
    assert_eq!(client.total_allocated(&f.token_a), 20);
    assert_eq!(TokenClient::new(&f.env, &f.token_a).balance(&f.vault), 20);
}

#[test]
fn test_upgrades_frozen_clears_pending_upgrade_and_blocks_execute() {
    let f = setup();
    f.env.mock_all_auths();
    let client = Mux204Client::new(&f.env, &f.vault);

    let candidate_hash = sha256_bytes(&f.env, b"candidate-wasm");
    client.propose_upgrade(&candidate_hash);
    f.env.ledger().with_mut(|li| li.timestamp += 604_800);
    client.freeze_upgrades();

    assert!(client.upgrades_frozen());
    f.env.as_contract(&f.vault, || {
        assert!(!f.env.storage().instance().has(&DataKey::PendingUpgrade));
    });
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(Error::UpgradesFrozen))
    );
    assert_eq!(
        client.try_propose_upgrade(&sha256_bytes(&f.env, b"new-wasm")),
        Err(Ok(Error::UpgradesFrozen))
    );
}

#[test]
fn test_xdr_all_40_error_discriminants_and_batch_sovereign_multi_context() {
    let env = Env::default();
    let expected_errors: [(Error, u32); 40] = [
        (Error::AlreadyInitialized, 1),
        (Error::NotInitialized, 2),
        (Error::UnauthorizedContext, 3),
        (Error::DirectExternalCallForbidden, 4),
        (Error::MultiContextForbiddenForOperator, 5),
        (Error::InvalidSigner, 6),
        (Error::InvalidSignature, 7),
        (Error::PqOnlyModeActive, 8),
        (Error::HybridRequired, 9),
        (Error::SovereignRequired, 10),
        (Error::OperatorExpired, 11),
        (Error::OperatorTokenNotAllowed, 12),
        (Error::PerTxCapExceeded, 13),
        (Error::DailyCapExceeded, 14),
        (Error::InvalidAmount, 15),
        (Error::InvalidDeposit, 16),
        (Error::InvalidMuxTarget, 17),
        (Error::MissingMuxId, 18),
        (Error::UnsupportedToken, 19),
        (Error::FeeOnTransferNotSupported, 20),
        (Error::InsufficientSubBalance, 21),
        (Error::InsolventPool, 22),
        (Error::SelfTransferNotAllowed, 23),
        (Error::AlreadyAttributed, 24),
        (Error::ColdRotationNotPending, 25),
        (Error::ColdRotationTimelocked, 26),
        (Error::CannotRemoveLastSovereign, 27),
        (Error::InvalidKeyLength, 28),
        (Error::InvalidSigLength, 29),
        (Error::InvalidContextLength, 30),
        (Error::InvalidColdHash, 31),
        (Error::Overflow, 32),
        (Error::InvalidClawbackReconcile, 33),
        (Error::ReconcilerBlockedInPqMode, 34),
        (Error::SameSubAccount, 35),
        (Error::UpgradeNotPending, 36),
        (Error::UpgradeTimelocked, 37),
        (Error::UpgradesFrozen, 38),
        (Error::ZeroKeyOrHashNotAllowed, 39),
        (Error::InvalidCapRange, 40),
    ];
    for (err, code) in expected_errors {
        let val: Val = err.into_val(&env);
        let sc = ScVal::try_from_val(&env, &val).unwrap();
        assert_eq!(sc, ScVal::Error(ScError::Contract(code)));
    }

    for (scheme, idx) in [(PqScheme::MlDsa44, 0_u32), (PqScheme::MlDsa65, 1), (PqScheme::MlDsa87, 2)] {
        let v_scheme: Val = scheme.into_val(&env);
        let sc = ScVal::try_from_val(&env, &v_scheme).unwrap();
        assert_eq!(sc, ScVal::U32(idx));
    }

    let b32 = BytesN::from_array(&env, &[0x11u8; 32]);
    let b64 = BytesN::from_array(&env, &[0x22u8; 64]);
    let b_var = Bytes::from_slice(&env, &[0x33u8; 8]);
    let variants = [
        (VaultSignature::OperatorEd25519(b32.clone(), b64.clone()), "OperatorEd25519", 3_usize),
        (VaultSignature::OperatorMlDsa44(b32.clone(), b_var.clone()), "OperatorMlDsa44", 3),
        (VaultSignature::SovereignMlDsa(b32.clone(), b_var.clone()), "SovereignMlDsa", 3),
        (VaultSignature::Hybrid(b32.clone(), b64, b32, b_var.clone()), "Hybrid", 5),
        (VaultSignature::ColdRecoveryWitness(PqScheme::MlDsa87, b_var.clone(), b_var), "ColdRecoveryWitness", 4),
    ];
    for (vsig, sym, len) in variants {
        let v_sig: Val = vsig.into_val(&env);
        let sc = ScVal::try_from_val(&env, &v_sig).unwrap();
        match sc {
            ScVal::Vec(Some(v)) => {
                assert_eq!(v.len(), len);
                assert_eq!(v[0], ScVal::Symbol(ScSymbol(StringM::try_from(sym).unwrap())));
            }
            other => panic!("unexpected VaultSignature ScVal: {:?}", other),
        }
    }

    // Batch sovereign multi-context allowed for Hybrid + SovereignMlDsa, rejected for OperatorMlDsa44
    let f = setup();
    let ext = MuxedAddress::from(Address::generate(&f.env));
    let two_ctx = vec![
        &f.env,
        withdraw_context(&f.env, &f.vault, 1, &f.token_a, &ext, 10),
        withdraw_context(&f.env, &f.vault, 2, &f.token_a, &ext, 20),
    ];
    let raw = [0x99u8; 32];
    let digest = direct_digest(&f.env, &raw);
    let ed_sig = f.ed_sk.sign(&digest).to_bytes();
    let pq_sig = f
        .pq65_sk
        .expanded_key()
        .sign_deterministic(&digest, CTX_SOVEREIGN)
        .unwrap()
        .encode()
        .to_vec();
    let hybrid_sig = VaultSignature::Hybrid(
        BytesN::from_array(&f.env, &f.ed_pk),
        BytesN::from_array(&f.env, &ed_sig),
        f.pq65_hash.clone(),
        Bytes::from_slice(&f.env, &pq_sig),
    );
    assert_eq!(
        check_auth_direct(&f.env, &f.vault, raw, hybrid_sig, two_ctx.clone()),
        Ok(())
    );

    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            raw,
            VaultSignature::OperatorMlDsa44(
                sha256_bytes(&f.env, b"op"),
                Bytes::from_slice(&f.env, &[0u8; 2420])
            ),
            two_ctx.clone()
        ),
        Err(Error::MultiContextForbiddenForOperator)
    );

    f.env.mock_all_auths();
    Mux204Client::new(&f.env, &f.vault).activate_pq_only_mode();
    assert_eq!(
        check_auth_direct(
            &f.env,
            &f.vault,
            raw,
            VaultSignature::SovereignMlDsa(f.pq65_hash.clone(), Bytes::from_slice(&f.env, &pq_sig)),
            two_ctx
        ),
        Ok(())
    );
}
