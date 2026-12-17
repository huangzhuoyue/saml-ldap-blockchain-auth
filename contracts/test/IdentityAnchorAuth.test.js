const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("IdentityAnchorAuth", function () {
  const saltOrg = "XAUAT-SAML-LDAP-BC-2026-SALT-9F3A7C1D";

  function computeIdHash(dn, uid) {
    return ethers.keccak256(ethers.toUtf8Bytes(`${dn}|${uid}|${saltOrg}`));
  }

  async function deployFixture() {
    const [admin, alice, bob, attacker] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("IdentityAnchorAuth", admin);
    const contract = await Factory.deploy();
    await contract.waitForDeployment();
    return { contract, admin, alice, bob, attacker };
  }

  it("binds identity and verifies valid EIP-191 signature (zero-gas eth_call)", async function () {
    const { contract, alice } = await deployFixture();
    const idHash = computeIdHash("uid=alice,ou=students,dc=xauat,dc=edu,dc=cn", "alice");
    await expect(contract.bindIdentity(idHash, alice.address))
      .to.emit(contract, "IdentityBound");

    const messageHash = ethers.keccak256(ethers.toUtf8Bytes("SIWE-CHALLENGE-123"));
    const rawSig = await alice.signMessage(ethers.getBytes(messageHash));
    const sig = ethers.Signature.from(rawSig);

    const [valid, reason] = await contract.verifyLoginSignature(
      idHash,
      messageHash,
      sig.v,
      sig.r,
      sig.s
    );
    expect(valid).to.equal(true);
    expect(reason).to.equal("OK");
  });

  it("rejects unanchored identity (TC-05 simulation)", async function () {
    const { contract, alice } = await deployFixture();
    const unknownIdHash = computeIdHash("uid=superadmin,ou=admin,dc=xauat,dc=edu,dc=cn", "superadmin");
    const messageHash = ethers.keccak256(ethers.toUtf8Bytes("SIWE-CHALLENGE-TAMPERED"));
    const sig = ethers.Signature.from(await alice.signMessage(ethers.getBytes(messageHash)));

    const [valid, reason] = await contract.verifyLoginSignature(
      unknownIdHash,
      messageHash,
      sig.v,
      sig.r,
      sig.s
    );
    expect(valid).to.equal(false);
    expect(reason).to.equal("IDENTITY_NOT_ANCHORED");
  });

  it("rejects wrong wallet signature (TC-04 simulation)", async function () {
    const { contract, alice, attacker } = await deployFixture();
    const idHash = computeIdHash("uid=alice,ou=students,dc=xauat,dc=edu,dc=cn", "alice");
    await contract.bindIdentity(idHash, alice.address);

    const messageHash = ethers.keccak256(ethers.toUtf8Bytes("SIWE-CHALLENGE-ATTACKER"));
    const sig = ethers.Signature.from(await attacker.signMessage(ethers.getBytes(messageHash)));

    const [valid, reason] = await contract.verifyLoginSignature(
      idHash,
      messageHash,
      sig.v,
      sig.r,
      sig.s
    );
    expect(valid).to.equal(false);
    expect(reason).to.equal("INVALID_WALLET_SIGNATURE");
  });

  it("revokes identity by admin or wallet owner and blocks subsequent logins (TC-06)", async function () {
    const { contract, alice, attacker } = await deployFixture();
    const idHash = computeIdHash("uid=alice,ou=students,dc=xauat,dc=edu,dc=cn", "alice");
    await contract.bindIdentity(idHash, alice.address);

    await expect(contract.connect(attacker).revokeIdentity(idHash))
      .to.be.revertedWith("UNAUTHORIZED");

    await expect(contract.connect(alice).revokeIdentity(idHash))
      .to.emit(contract, "IdentityRevoked");

    const [wallet, active] = await contract.getIdentity(idHash);
    expect(wallet).to.equal(alice.address);
    expect(active).to.equal(false);

    const messageHash = ethers.keccak256(ethers.toUtf8Bytes("SIWE-CHALLENGE-REVOKED"));
    const sig = ethers.Signature.from(await alice.signMessage(ethers.getBytes(messageHash)));
    const [valid, reason] = await contract.verifyLoginSignature(
      idHash,
      messageHash,
      sig.v,
      sig.r,
      sig.s
    );
    expect(valid).to.equal(false);
    expect(reason).to.equal("IDENTITY_REVOKED");
  });

  it("audits login on-chain and prevents replay / expiry in verifyAndAuditLogin", async function () {
    const { contract, bob } = await deployFixture();
    const idHash = computeIdHash("uid=bob,ou=faculty,dc=xauat,dc=edu,dc=cn", "bob");
    await contract.bindIdentity(idHash, bob.address);

    const latestBlock = await ethers.provider.getBlock("latest");
    const expiresAt = latestBlock.timestamp + 120;
    const nonceHash = ethers.keccak256(ethers.toUtf8Bytes("nonce-1"));
    const messageHash = ethers.keccak256(ethers.toUtf8Bytes("SIWE-AUDIT-1"));
    const sig = ethers.Signature.from(await bob.signMessage(ethers.getBytes(messageHash)));

    await expect(
      contract.verifyAndAuditLogin(idHash, nonceHash, expiresAt, messageHash, sig.v, sig.r, sig.s)
    ).to.emit(contract, "LoginAudited");

    await expect(
      contract.verifyAndAuditLogin(idHash, nonceHash, expiresAt, messageHash, sig.v, sig.r, sig.s)
    ).to.be.revertedWith("NONCE_REPLAYED");

    const expiredAt = latestBlock.timestamp - 10;
    const nonceHash2 = ethers.keccak256(ethers.toUtf8Bytes("nonce-2"));
    await expect(
      contract.verifyAndAuditLogin(idHash, nonceHash2, expiredAt, messageHash, sig.v, sig.r, sig.s)
    ).to.be.revertedWith("NONCE_EXPIRED");
  });
});
