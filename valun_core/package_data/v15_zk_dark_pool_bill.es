{
  // Valun V15: Zero-Knowledge Dark-Pool Commercial Bill (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  //
  // Solves the institutional transparency trap on public blockchains WITHOUT Monero's un-auditable
  // opacity and WITHOUT Zcash's heavy zk-SNARK circuits or trusted setup:
  //   - ZERO plaintext bill amount (hidden in homomorphic Pedersen commitment C = v*H + r*G in R6)
  //   - ZERO plaintext beneficiary identity (fresh unlinkable DH stealth one-time key in R5)
  //   - ZERO plaintext work/client spec (salted blake2b256 commitment in R8)
  //   - ZERO underwriting-house leakage (native 1-of-4 Sigma `anyOf` ring in R7)
  //   - Zcash-style selective disclosure via Read-Only Viewing Key encrypted note in R9 + native
  //     Chaum-Pedersen `proveDHTuple` auditor proof (Path 3)!
  //
  // NUMS Secondary Generator H on secp256k1 (nobody knows log_G(H)):
  //   0x02 || sha256("valun/v15/pedersen-H/1:" || 0x02)
  //   = 024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53
  //
  // Box Layout:
  //   R4: Coll[Byte]         (33B) — ephemeralR33 (DH stealth ephemeral pubkey for viewing-key scan)
  //   R5: GroupElement             — stealthBenefPk (unlinkable one-time stealth spend pubkey)
  //   R6: GroupElement             — pedersenC = v*H + r*G (confidential bill face value commitment)
  //   R7: Coll[GroupElement] (4)   — [house0, house1, house2, house3] (1-of-4 Acceptance House ring)
  //   R8: Coll[Byte]         (32B) — saltedSpecHash (blake2b256(salt || workSpec))
  //   R9: Coll[Byte]         (72B) — encryptedViewingNote (decryptable ONLY by Zcash-style view_sk)
  //
  // Context Variables:
  //   #0: Byte         — action:
  //                        0 = ZK Confidential Split / Netting (C_in == C_out0 * C_out1 * deltaR)
  //                        1 = Selective Pedersen Opening & L1 Settlement (C_in == v*H + R_blind)
  //                        2 = Anonymous 1-of-4 Acceptance House Ring Factoring (`anyOf` Sigma ring!)
  //                        3 = Native Chaum-Pedersen `proveDHTuple` Selective-Disclosure Audit
  //   #1: GroupElement — deltaRPoint (action 0) | rBlindPoint (action 1) | viewPk (action 3)
  //   #2: Long         — openedValue (action 1)
  //   #3: GroupElement — sharedSecretS (action 3)

  val pedersenH = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val action    = getVar[Byte](0).getOrElse((-1).toByte)

  val ephemR         = SELF.R4[Coll[Byte]].get
  val stealthBenefPk = SELF.R5[GroupElement].get
  val pedersenC      = SELF.R6[GroupElement].get
  val houseRing      = SELF.R7[Coll[GroupElement]].get
  val saltedSpec     = SELF.R8[Coll[Byte]].get
  val encNote        = SELF.R9[Coll[Byte]].get

  val baseValid =
    INPUTS(0).id == SELF.id &&
    ephemR.size == 33 &&
    houseRing.size == 4 &&
    saltedSpec.size == 32 &&
    encNote.size >= 72

  // CSE-safe optional extraction of context variables and outputs across branches
  val var1Opt   = getVar[GroupElement](1)
  val var1Pt    = var1Opt.getOrElse(groupGenerator)
  val var2Opt   = getVar[Long](2)
  val var2Long  = var2Opt.getOrElse(0L)
  val var3Opt   = getVar[GroupElement](3)
  val var3Pt    = var3Opt.getOrElse(groupGenerator)

  val out0      = OUTPUTS(0)
  val hasOut1   = OUTPUTS.size >= 2
  val out1      = if (hasOut1) OUTPUTS(1) else out0

  val out0R4    = out0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val out0R5Opt = out0.R5[GroupElement]
  val out0R5    = out0R5Opt.getOrElse(groupGenerator)
  val out0R6Opt = out0.R6[GroupElement]
  val out0R6    = out0R6Opt.getOrElse(groupGenerator)
  val out0R7    = out0.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
  val out0R8    = out0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
  val out0R9    = out0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

  val out1R4    = out1.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val out1R5Opt = out1.R5[GroupElement]
  val out1R6Opt = out1.R6[GroupElement]
  val out1R6    = out1R6Opt.getOrElse(groupGenerator)
  val out1R7    = out1.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
  val out1R8    = out1.R8[Coll[Byte]].getOrElse(Coll[Byte]())
  val out1R9    = out1.R9[Coll[Byte]].getOrElse(Coll[Byte]())

  if (!baseValid) {
    sigmaProp(false)
  } else if (action == 0.toByte) {
    // Path 0: Zero-Knowledge Confidential Split / Multilateral Netting!
    // Proves v_0 + v_1 == v_in in 100% ZERO KNOWLEDGE via homomorphic Pedersen conservation:
    //   C_in == C_out0 * C_out1 * deltaR  AND  proveDlog(deltaR)  AND  proveDlog(stealthBenefPk)
    val splitPreserved =
      var1Opt.isDefined &&
      hasOut1 &&
      out0.propositionBytes == SELF.propositionBytes &&
      out1.propositionBytes == SELF.propositionBytes &&
      out0R4.size == 33 &&
      out1R4.size == 33 &&
      out0R5Opt.isDefined &&
      out1R5Opt.isDefined &&
      out0R6Opt.isDefined &&
      out1R6Opt.isDefined &&
      out0R7 == houseRing &&
      out1R7 == houseRing &&
      out0R8 == saltedSpec &&
      out1R8 == saltedSpec &&
      out0R9.size >= 72 &&
      out1R9.size >= 72 &&
      pedersenC == out0R6.multiply(out1R6).multiply(var1Pt)

    sigmaProp(splitPreserved) && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
  } else if (action == 1.toByte) {
    // Path 1: Selective Pedersen Opening & Verified L1 Collateral Settlement!
    // Opens exact hidden face value `v` against on-chain payout: C_in == H.exp(v) * R_blind && proveDlog(R_blind)
    val safeOpenVal = if (var2Long > 0L) var2Long else 1L
    val openedOk =
      var1Opt.isDefined &&
      var2Opt.isDefined &&
      var2Long > 0L &&
      pedersenC == pedersenH.exp(safeOpenVal.toBigInt).multiply(var1Pt) &&
      out0.value >= var2Long

    sigmaProp(openedOk) && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
  } else if (action == 2.toByte) {
    // Path 2: Anonymous 1-of-4 Acceptance House Ring Factoring (`anyOf` CDS Sigma Ring Proof!)
    // Proves ONE of the 4 solvent Acceptance Houses endorsed/factored the bill WITHOUT revealing which house!
    val ringFactorPreserved =
      out0.propositionBytes == SELF.propositionBytes &&
      out0.value >= SELF.value &&
      out0.tokens == SELF.tokens &&
      out0R4.size == 33 &&
      out0R5Opt.isDefined &&
      out0R5 != stealthBenefPk &&
      out0R6Opt.isDefined &&
      out0R6 == pedersenC &&
      out0R7 == houseRing &&
      out0R8 == saltedSpec &&
      out0R9.size >= 72

    val anonymousHouseRing =
      proveDlog(houseRing(0)) ||
      proveDlog(houseRing(1)) ||
      proveDlog(houseRing(2)) ||
      proveDlog(houseRing(3))

    sigmaProp(ringFactorPreserved) && anonymousHouseRing && proveDlog(stealthBenefPk)
  } else if (action == 3.toByte) {
    // Path 3: Native Ergo Chaum-Pedersen Viewing-Key Selective-Disclosure Proof (`proveDHTuple`)!
    // Refreshes the identical bill box while proving in L1 consensus that `sharedS == view_sk * ephemR`
    // WITHOUT revealing `view_sk`!
    val unchanged =
      var1Opt.isDefined &&
      var3Opt.isDefined &&
      out0.propositionBytes == SELF.propositionBytes &&
      out0.value >= SELF.value &&
      out0.tokens == SELF.tokens &&
      out0R4 == ephemR &&
      out0R5Opt.isDefined &&
      out0R5 == stealthBenefPk &&
      out0R6Opt.isDefined &&
      out0R6 == pedersenC &&
      out0R7 == houseRing &&
      out0R8 == saltedSpec &&
      out0R9 == encNote

    sigmaProp(unchanged) && proveDHTuple(groupGenerator, decodePoint(ephemR), var1Pt, var3Pt)
  } else {
    sigmaProp(false)
  }
}
