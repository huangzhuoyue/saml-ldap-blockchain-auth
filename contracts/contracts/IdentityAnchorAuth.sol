// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IdentityAnchorAuth
 * @notice On-chain salted identity commitment registry and EIP-191 wallet signature verifier
 *         for SAML 2.0 / LDAP enhanced authentication.
 */
contract IdentityAnchorAuth {
    struct IdentityRecord {
        address wallet;      // 绑定的用户钱包地址
        bool active;         // 身份激活/吊销状态
        uint64 updatedAt;    // 最近更新时间戳
    }

    address public admin;
    mapping(bytes32 => IdentityRecord) private records;
    mapping(bytes32 => bool) public consumedNonces;

    event IdentityBound(bytes32 indexed idHash, address indexed wallet, uint64 ts);
    event IdentityRevoked(bytes32 indexed idHash, address indexed operator, uint64 ts);
    event LoginAudited(bytes32 indexed idHash, bytes32 indexed nonceHash, uint64 ts);

    modifier onlyAdmin() {
        require(msg.sender == admin, "ONLY_ADMIN");
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    function bindIdentity(bytes32 idHash, address wallet) external onlyAdmin {
        require(idHash != bytes32(0) && wallet != address(0), "INVALID_PARAMS");
        records[idHash] = IdentityRecord(wallet, true, uint64(block.timestamp));
        emit IdentityBound(idHash, wallet, uint64(block.timestamp));
    }

    function revokeIdentity(bytes32 idHash) external {
        IdentityRecord storage rec = records[idHash];
        require(rec.wallet != address(0), "IDENTITY_NOT_ANCHORED");
        require(msg.sender == admin || msg.sender == rec.wallet, "UNAUTHORIZED");
        rec.active = false;
        rec.updatedAt = uint64(block.timestamp);
        emit IdentityRevoked(idHash, msg.sender, uint64(block.timestamp));
    }

    function getIdentity(bytes32 idHash)
        external
        view
        returns (address wallet, bool active, uint64 updatedAt)
    {
        IdentityRecord memory rec = records[idHash];
        return (rec.wallet, rec.active, rec.updatedAt);
    }

    function verifyLoginSignature(
        bytes32 idHash,
        bytes32 messageHash,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external view returns (bool valid, string memory reason) {
        IdentityRecord memory rec = records[idHash];
        if (rec.wallet == address(0)) return (false, "IDENTITY_NOT_ANCHORED");
        if (!rec.active) return (false, "IDENTITY_REVOKED");
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash)
        );
        address recovered = ecrecover(ethHash, v, r, s);
        if (recovered == address(0) || recovered != rec.wallet) {
            return (false, "INVALID_WALLET_SIGNATURE");
        }
        return (true, "OK");
    }

    function verifyAndAuditLogin(
        bytes32 idHash,
        bytes32 nonceHash,
        uint64 expiresAt,
        bytes32 messageHash,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bool) {
        require(block.timestamp <= expiresAt, "NONCE_EXPIRED");
        require(!consumedNonces[nonceHash], "NONCE_REPLAYED");
        IdentityRecord memory rec = records[idHash];
        require(rec.wallet != address(0) && rec.active, "IDENTITY_INVALID");
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash)
        );
        require(ecrecover(ethHash, v, r, s) == rec.wallet, "INVALID_WALLET_SIGNATURE");
        consumedNonces[nonceHash] = true;
        emit LoginAudited(idHash, nonceHash, uint64(block.timestamp));
        return true;
    }
}
