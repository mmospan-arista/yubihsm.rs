use crate::{object, rsa::SignatureAlgorithm, Client};
use rsa::{
    pss::{get_default_pss_signature_algo_id, Signature, VerifyingKey},
    RsaPublicKey,
};
use signature::Error;
use spki::{der::oid::AssociatedOid, AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier};
use std::marker::PhantomData;

/// RSA signature provider for yubihsm-client
pub struct Signer<S>
where
    S: SignatureAlgorithm,
{
    /// YubiHSM client.
    client: Client,

    /// ID of an ECDSA key to perform signatures with.
    signing_key_id: object::Id,

    /// Verifying key which corresponds to this signer.
    verifying_key: VerifyingKey<S>,

    /// PSS salt length override. None uses digest length (default).
    salt_len: Option<u16>,

    /// Algorithm used when signing messages
    _algorithm: PhantomData<S>,
}

impl<S> Signer<S>
where
    S: SignatureAlgorithm,
{
    /// Create a new YubiHSM-backed RSA-PSS signer
    pub fn create(client: Client, signing_key_id: object::Id) -> Result<Self, Error> {
        Self::create_inner(client, signing_key_id, None)
    }

    /// Create a new YubiHSM-backed RSA-PSS signer with an explicit salt length
    pub fn create_with_salt_len(
        client: Client,
        signing_key_id: object::Id,
        salt_len: u16,
    ) -> Result<Self, Error> {
        Self::create_inner(client, signing_key_id, Some(salt_len))
    }

    fn create_inner(
        client: Client,
        signing_key_id: object::Id,
        salt_len: Option<u16>,
    ) -> Result<Self, Error> {
        let public_key = client
            .get_public_key(signing_key_id)?
            .rsa()
            .ok_or_else(Error::new)?;

        let verifying_key = VerifyingKey::<S>::new(public_key);

        Ok(Self {
            client,
            signing_key_id,
            verifying_key,
            salt_len,
            _algorithm: PhantomData,
        })
    }

    /// Return the RSA public key used by this signer
    pub fn public_key(&self) -> RsaPublicKey {
        let verifying_key = self.verifying_key.clone();
        verifying_key.into()
    }

    /// Return the RSASSA-PSS verifier attached to the key of this instance
    pub fn verifying_key(&self) -> VerifyingKey<S> {
        self.verifying_key.clone()
    }
}

impl<S> signature::Signer<Signature> for Signer<S>
where
    S: SignatureAlgorithm,
{
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        match self.salt_len {
            Some(len) => self
                .client
                .sign_rsa_pss_with_salt_len::<S>(self.signing_key_id, msg, len)?
                .as_slice()
                .try_into(),
            None => self
                .client
                .sign_rsa_pss::<S>(self.signing_key_id, msg)?
                .as_slice()
                .try_into(),
        }
    }
}

impl<S> signature::Keypair for Signer<S>
where
    S: SignatureAlgorithm,
{
    type VerifyingKey = VerifyingKey<S>;

    fn verifying_key(&self) -> VerifyingKey<S> {
        self.verifying_key.clone()
    }
}

impl<S> DynSignatureAlgorithmIdentifier for Signer<S>
where
    S: SignatureAlgorithm + AssociatedOid,
{
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        get_default_pss_signature_algo_id::<S>()
    }
}
