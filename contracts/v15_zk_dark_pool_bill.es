{
  // Valun V15 (v2 Ironclad): Zero-Knowledge Dark-Pool Commercial Bill (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  //
  // Hardened against T1-06 (Negative-Wrap Pedersen Split Inflation):
  //   - Path 0 (ZK Confidential Split) now verifies native Ergo 6.0.8 L1 24-bit Zero-Knowledge Range
  //     Proofs (`allZK` over 48 `COR(ProveDlog(C_i), ProveDlog(C_i * -H_u))` bit commitments in var #4,
  //     quantum unit = 100,000 nanoERG -> [0, 1,677.7215 ERG]) on BOTH child bills `out0` and `out1`,
  //     making negative-wrap inflation (`v_1 = -X mod N`) mathematically impossible in Ergo L1 consensus!
  //   - Path 1 (Selective Pedersen Opening & Settlement) verifies a dedicated payout output with
  //     `out0.propositionBytes != SELF.propositionBytes` and `out0.value >= var2Long`.
  //
  // NUMS Secondary Generator H on secp256k1 (zero trapdoor):
  //   H   = 024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53
  //   -Hu = -(100_000 * H) = 0369419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434
  //
  // Context Variables:
  //   #0: Byte               — action (0=zk_split, 1=open_settle, 2=1of4_ring_factor, 3=dht_view_audit)
  //   #1: GroupElement       — deltaRPoint (0) | rBlindPoint (1) | viewPk (3)
  //   #2: Long               — openedValue (1)
  //   #3: GroupElement       — sharedSecretS (3)
  //   #4: Coll[GroupElement] — 48 MSB-first bit commitments (24 for out0.R6 || 24 for out1.R6) on Path 0!

  val pedersenH = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val negHu     = decodePoint(fromBase16("0369419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434"))
  val action    = getVar[Byte](0).getOrElse((-1).toByte)

  val ephemR         = SELF.R4[Coll[Byte]].get
  val stealthBenefPk = SELF.R5[GroupElement].get
  val pedersenC      = SELF.R6[GroupElement].get
  val houseRing      = SELF.R7[Coll[GroupElement]].get
  val saltedSpec     = SELF.R8[Coll[Byte]].get
  val encNote        = SELF.R9[Coll[Byte]].get

  val shapeValid =
    ephemR.size == 33 &&
    houseRing.size == 4 &&
    saltedSpec.size == 32 &&
    encNote.size >= 72

  val var1Opt   = getVar[GroupElement](1)
  val var1Pt    = var1Opt.getOrElse(groupGenerator)
  val var2Opt   = getVar[Long](2)
  val var2Long  = var2Opt.getOrElse(0L)
  val var3Opt   = getVar[GroupElement](3)
  val var3Pt    = var3Opt.getOrElse(groupGenerator)

  val hasAuthTok = SELF.tokens.size >= 1
  val isTokBill  = SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L

  val out0      = OUTPUTS(0)
  val hasOut1   = OUTPUTS.size >= 2
  val out1      = if (hasOut1) OUTPUTS(1) else out0
  val hasOut2   = OUTPUTS.size >= 3
  val out2      = if (hasOut2) OUTPUTS(2) else out0

  // For tokenized V16-authenticated bills on Path 0, children live at OUTPUTS(1) & OUTPUTS(2) alongside V16 Vault OUTPUTS(0);
  // for standalone untokenized bills (`SELF.tokens.size == 0`), children live at OUTPUTS(0) & OUTPUTS(1).
  val childA    = if (action != 0.toByte) SELF else if (hasAuthTok) out1 else out0
  val childB    = if (action != 0.toByte) SELF else if (hasAuthTok) out2 else out1

  val out0R4    = childA.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val out0R5Opt = childA.R5[GroupElement]
  val out0R5    = out0R5Opt.getOrElse(groupGenerator)
  val out0R6Opt = childA.R6[GroupElement]
  val out0R6    = out0R6Opt.getOrElse(groupGenerator)
  val out0R7    = childA.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
  val out0R8    = childA.R8[Coll[Byte]].getOrElse(Coll[Byte]())
  val out0R9    = childA.R9[Coll[Byte]].getOrElse(Coll[Byte]())

  val out1R4    = childB.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val out1R5Opt = childB.R5[GroupElement]
  val out1R6Opt = childB.R6[GroupElement]
  val out1R6    = out1R6Opt.getOrElse(groupGenerator)
  val out1R7    = childB.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
  val out1R8    = childB.R8[Coll[Byte]].getOrElse(Coll[Byte]())
  val out1R9    = childB.R9[Coll[Byte]].getOrElse(Coll[Byte]())

  // Avoid evaluating bill-typed registers on the vault (R5 is Coll[Long]).
  val p0 = if (action == 2.toByte || action == 3.toByte) out0 else SELF
  val p0R4    = p0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val p0R5Opt = p0.R5[GroupElement]
  val p0R5    = p0R5Opt.getOrElse(groupGenerator)
  val p0R6Opt = p0.R6[GroupElement]
  val p0R6    = p0R6Opt.getOrElse(groupGenerator)
  val p0R7    = p0.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
  val p0R8    = p0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
  val p0R9    = p0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

  if (!shapeValid) {
    sigmaProp(false)
  } else if (action == 4.toByte && INPUTS.size >= 2 && OUTPUTS.size >= 3) {
    // Path 4 pairs with Action 7. R8 = maturity (8-byte BE) || salted digest (24 bytes).
    // Every permitted split, transfer and audit preserves R8, even on box recreation.
    val maturity = byteArrayToLong(saltedSpec.slice(0, 8))
    val vault = INPUTS(0)
    val successor = OUTPUTS(0)
    val payout = OUTPUTS(1)
    val valid =
      shapeValid &&
      maturity > 0L && maturity <= HEIGHT.toLong - 2160L &&
      INPUTS(1).id == SELF.id &&
      SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L &&
      vault.tokens.size == 2 && vault.tokens(1)._1 == SELF.tokens(0)._1 &&
      successor.propositionBytes == vault.propositionBytes &&
      successor.tokens.size == 2 && successor.tokens(0) == vault.tokens(0) &&
      successor.tokens(1)._1 == SELF.tokens(0)._1 &&
      successor.tokens(1)._2 == vault.tokens(1)._2 + 1L &&
      var1Opt.isDefined && var2Long > 0L &&
      vault.value - successor.value == var2Long &&
      payout.propositionBytes == proveDlog(stealthBenefPk).propBytes &&
      payout.value == var2Long && payout.tokens.size == 0 &&
      pedersenC == pedersenH.exp(var2Long.toBigInt).multiply(var1Pt)

    sigmaProp(valid) && proveDlog(stealthBenefPk) && proveDlog(var1Pt)
  } else if (action == 0.toByte) {
    // Path 0: Zero-Knowledge Confidential Split with Strict Token Conservation + V16 Co-Spend + 24-Bit Range Proofs (T1-03 & T1-06 v0.9.4!)
    val rangeBitsOpt = getVar[Coll[GroupElement]](4)
    val rangeBits    = rangeBitsOpt.getOrElse(Coll[GroupElement]())
    val bitsOk       = rangeBitsOpt.isDefined && rangeBits.size == 48
    val rangeReconOk = if (bitsOk) {
      val b0     = rangeBits.slice(0, 24)
      val b1     = rangeBits.slice(24, 48)
      val recon0 = b0.slice(1, 24).fold(b0(0), { (acc: GroupElement, ci: GroupElement) => acc.multiply(acc).multiply(ci) })
      val recon1 = b1.slice(1, 24).fold(b1(0), { (acc: GroupElement, ci: GroupElement) => acc.multiply(acc).multiply(ci) })
      recon0 == out0R6 && recon1 == out1R6
    } else false

    val authSplitOk = if (hasAuthTok) {
      val hasCoIo = INPUTS.size >= 2 && INPUTS(1).id == SELF.id && OUTPUTS.size >= 3 && OUTPUTS.size <= 4
      val bankIn  = INPUTS(0)
      val bankOut = OUTPUTS(0)
      isTokBill &&
      hasCoIo &&
      bankIn.tokens.size == 2 &&
      bankIn.tokens(1)._1 == SELF.tokens(0)._1 &&
      bankOut.propositionBytes == bankIn.propositionBytes &&
      bankOut.tokens.size == 2 &&
      bankOut.tokens(0) == bankIn.tokens(0) &&
      bankOut.tokens(1)._1 == bankIn.tokens(1)._1 &&
      bankOut.tokens(1)._2 == bankIn.tokens(1)._2 - 1L &&
      childA.tokens == SELF.tokens &&
      childB.tokens == SELF.tokens
    } else {
      INPUTS(0).id == SELF.id &&
      hasOut1 &&
      childA.tokens.size == 0 &&
      childB.tokens.size == 0
    }

    val splitPreserved =
      var1Opt.isDefined &&
      authSplitOk &&
      bitsOk &&
      rangeReconOk &&
      childA.propositionBytes == SELF.propositionBytes &&
      childB.propositionBytes == SELF.propositionBytes &&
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

    if (splitPreserved) {
      val bitRangeZk = rangeBits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
        acc && (proveDlog(ci) || proveDlog(ci.multiply(negHu)))
      })
      bitRangeZk && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
    } else {
      sigmaProp(false)
    }
  } else if (action == 1.toByte) {
    // Path 1: Selective Pedersen Opening & Verified L1 Collateral Settlement (reclaims billAuthId into V16 Vault when tokenized!)
    val safeOpenVal = if (var2Long > 0L) var2Long else 1L
    val authReclaimOk = if (hasAuthTok) {
      isTokBill &&
      INPUTS.size >= 2 &&
      OUTPUTS.size >= 2 &&
      INPUTS(1).tokens.size == 2 &&
      OUTPUTS(1).tokens.size == 2 &&
      OUTPUTS(1).propositionBytes == INPUTS(1).propositionBytes &&
      INPUTS(1).tokens(1)._1 == SELF.tokens(0)._1 &&
      OUTPUTS(1).tokens(1)._1 == SELF.tokens(0)._1 &&
      OUTPUTS(1).tokens(1)._2 > INPUTS(1).tokens(1)._2
    } else true

    val openedOk =
      INPUTS(0).id == SELF.id &&
      var1Opt.isDefined &&
      var2Opt.isDefined &&
      var2Long > 0L &&
      authReclaimOk &&
      out0.propositionBytes != SELF.propositionBytes &&
      out0.tokens.size == 0 &&
      pedersenC == pedersenH.exp(safeOpenVal.toBigInt).multiply(var1Pt) &&
      out0.value >= var2Long

    sigmaProp(openedOk) && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
  } else if (action == 2.toByte) {
    // Path 2: Anonymous 1-of-4 Acceptance House Ring Factoring (`anyOf` CDS Sigma Ring Proof!)
    val ringFactorPreserved =
      INPUTS(0).id == SELF.id &&
      out0.propositionBytes == SELF.propositionBytes &&
      out0.value >= SELF.value &&
      out0.tokens == SELF.tokens &&
      p0R4.size == 33 &&
      p0R5Opt.isDefined &&
      p0R5 != stealthBenefPk &&
      p0R6Opt.isDefined &&
      p0R6 == pedersenC &&
      p0R7 == houseRing &&
      p0R8 == saltedSpec &&
      p0R9.size >= 72

    val anonymousHouseRing =
      proveDlog(houseRing(0)) ||
      proveDlog(houseRing(1)) ||
      proveDlog(houseRing(2)) ||
      proveDlog(houseRing(3))

    sigmaProp(ringFactorPreserved) && anonymousHouseRing && proveDlog(stealthBenefPk)
  } else if (action == 3.toByte) {
    // Path 3: Native Ergo Chaum-Pedersen Viewing-Key Selective-Disclosure Proof (`proveDHTuple`)!
    val unchanged =
      INPUTS(0).id == SELF.id &&
      var1Opt.isDefined &&
      var3Opt.isDefined &&
      out0.propositionBytes == SELF.propositionBytes &&
      out0.value >= SELF.value &&
      out0.tokens == SELF.tokens &&
      p0R4 == ephemR &&
      p0R5Opt.isDefined &&
      p0R5 == stealthBenefPk &&
      p0R6Opt.isDefined &&
      p0R6 == pedersenC &&
      p0R7 == houseRing &&
      p0R8 == saltedSpec &&
      p0R9 == encNote

    sigmaProp(unchanged) && proveDHTuple(groupGenerator, decodePoint(ephemR), var1Pt, var3Pt) && proveDlog(stealthBenefPk)
  } else {
    sigmaProp(false)
  }
}
