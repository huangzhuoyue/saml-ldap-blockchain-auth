const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

function computeIdHash(dn, uid, saltOrg) {
  return hre.ethers.keccak256(hre.ethers.toUtf8Bytes(`${dn}|${uid}|${saltOrg}`));
}

async function main() {
  const saltOrg = process.env.ORG_SALT || "XAUAT-SAML-LDAP-BC-2026-SALT-9F3A7C1D";
  const signers = await hre.ethers.getSigners();
  const [admin, aliceSigner, bobSigner, attackerSigner, daveSigner] = signers;

  const Factory = await hre.ethers.getContractFactory("IdentityAnchorAuth", admin);
  const contract = await Factory.deploy();
  await contract.waitForDeployment();
  const contractAddress = await contract.getAddress();

  const anchoredUsers = [
    {
      uid: "alice",
      dn: "uid=alice,ou=students,dc=xauat,dc=edu,dc=cn",
      wallet: aliceSigner.address
    },
    {
      uid: "bob",
      dn: "uid=bob,ou=faculty,dc=xauat,dc=edu,dc=cn",
      wallet: bobSigner.address
    },
    {
      uid: "dave",
      dn: "uid=dave,ou=students,dc=xauat,dc=edu,dc=cn",
      wallet: daveSigner.address
    }
  ];

  const bindings = {};
  for (const user of anchoredUsers) {
    const idHash = computeIdHash(user.dn, user.uid, saltOrg);
    const tx = await contract.bindIdentity(idHash, user.wallet);
    await tx.wait();
    bindings[user.uid] = {
      idHash,
      wallet: user.wallet,
      active: true
    };
  }

  const artifact = await hre.artifacts.readArtifact("IdentityAnchorAuth");
  const network = await hre.ethers.provider.getNetwork();

  const deployment = {
    contractName: "IdentityAnchorAuth",
    contractAddress,
    chainId: Number(network.chainId),
    rpcUrl: process.env.BLOCKCHAIN_RPC_URL || "http://127.0.0.1:8545",
    adminAddress: admin.address,
    saltOrg,
    bindings,
    demoAccounts: {
      admin: admin.address,
      alice: aliceSigner.address,
      bob: bobSigner.address,
      attacker: attackerSigner.address,
      dave: daveSigner.address
    },
    abi: artifact.abi,
    deployedAt: new Date().toISOString()
  };

  const outPath =
    process.env.DEPLOYMENT_OUT ||
    path.resolve(__dirname, "..", "..", "runtime", "deployment.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(deployment, null, 2), "utf8");

  console.log("IdentityAnchorAuth deployed to:", contractAddress);
  console.log("Admin:", admin.address);
  console.log("Deployment metadata written to:", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
