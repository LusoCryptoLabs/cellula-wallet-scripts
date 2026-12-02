use ckb_std::error::SysError;

#[repr(i8)]
#[derive(Debug, Clone, Copy)]
pub enum Error {
    // ckb-std SysError passthrough (1..=4)
    IndexOutOfBound = 1,
    ItemMissing = 2,
    LengthNotEnough = 3,
    Encoding = 4,

    // domain (20+)
    BadArgs = 20,         // lock.args is neither a 32-byte account_id nor a starter's 22 bytes with a known algo
    ConfigNotFound,       // no Config Cell dep with type_hash == account_id
    ConfigNotUnique,      // more than one matched (TYPE_ID makes this impossible; defensive)
    WitnessMissing,       // WitnessArgs.lock absent on the group's first input
    BadWitness,           // witness too short / bad mode / bad field
    BadAuthIndex,         // auth_index out of range
    AuthFailed,           // ckb-auth rejected a signature
    CapExceeded,          // per-tx outflow exceeded the authenticator's cap
    NotOneInOneOut,       // a recovery moves the Config Cell alone: no other cell of the account in the group
    PolicyViolation,      // an in/out Config invariant was broken
    QuorumNotMet,         // recovery sigs below threshold / duplicate / out-of-range index
    TimelockNotMet,       // Finalize without the required relative-block since
    PendingMissing,       // Finalize with no pending recovery
    PendingMismatch,      // new authenticators hash != pending_root
    ConfigNotOwned,       // the Config Cell dep is not under this account's own lock
    ConfigCapacityTaken,  // a recovery step left the Config Cell with less than it had, less a fee
    ConfigNotTypeId,      // the Config Cell's type is not TYPE_ID: another type could be copied into a second cell
    UnknownAuthLibrary,   // a committed key or guardian names a library the account does not already use
    CappedTypedCell,      // a capped key's spend touches a typed cell: the cap counts CKB only
    UnsupportedAlgorithm, // a record names ckb-auth's OwnerLock (0xFC), which accepts with no signature
    CappedVeto,           // a Cancel signed only by capped keys: a capped key can never stop a recovery
    BadPayer,             // a recovery moves more than the Config Cell and one plain cell of one lock
}

impl From<SysError> for Error {
    fn from(err: SysError) -> Self {
        match err {
            SysError::IndexOutOfBound => Error::IndexOutOfBound,
            SysError::ItemMissing => Error::ItemMissing,
            SysError::LengthNotEnough(_) => Error::LengthNotEnough,
            SysError::Encoding => Error::Encoding,
            _ => Error::Encoding,
        }
    }
}
