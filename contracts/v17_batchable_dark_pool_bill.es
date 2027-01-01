{
  // Valun V17 (v2 Ironclad): Batchable Zero-Knowledge Dark-Pool Commercial Bill (Unmodified Ergo 6.0.8 L1!)
  //
  // Hardened against Operation Ironclad findings T1-03 & T1-06:
  //   - T1-03 #3 (Dedicated Per-Bill Payout Output in Path 1): Path 1 (`action == 1`) NEVER compares
  //     `openedValue` against the Bank Vault's total balance `OUTPUTS(0).value`! Instead, var #3 supplies
  //     `payoutOutIdx >= 1`, requiring a dedicated payout box `pOut = OUTPUTS(payoutOutIdx)` with
  //     `pOut.propositionBytes != SELF.propositionBytes`, `pOut.tokens.size == 0`, `pOut.value >= var2Long`,
  //     and `pOut.R4[Coll[Byte]] == Some(SELF.id)` — preventing cross-bill payout double-counting!
  //   - T1-06 (Vault-Co-Signed ZK Split + Native L1 24-Bit Range Proofs): Path 0 (`action == 0`) requires
  //     co-spending the V17 Bank Vault (`INPUTS(0)` -> `OUTPUTS(0)`) to dispense `+1` `billAuthTokenId`
  //     into the two split children (`OUTPUTS(1)` and `OUTPUTS(2)`) so `activeBills` can NEVER desync,
  //     AND verifies native Ergo L1 24-bit `allZK` range proofs (`var #4`, 48 GroupElements, unit = 100,000)
  //     proving `0 <= v_0, v_1 < 1,677.7215 ERG` (killing negative-wrap split inflation in consensus)!
  //
  // Context Variables:
  //   #0: Byte               — action (0=co_signed_zk_split, 1=batchable_open_settle, 2=1of4_ring_factor, 3=dht_view_audit)
  //   #1: GroupElement       — deltaRPoint (0) | rBlindPoint (1) | viewPk (3)
  //   #2: Long               — openedValue (1)
  //   #3: Int / GroupElement — payoutOutIdx (Int, action 1) | sharedSecretS (GroupElement, action 3)
  //   #4: Coll[GroupElement] — 48 MSB-first bit commitments (24 for OUTPUTS(1) || 24 for OUTPUTS(2), action 0)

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

  val var1Opt  = getVar[GroupElement](1)
  val var1Pt   = var1Opt.getOrElse(groupGenerator)
  val var2Opt  = getVar[Long](2)
  val var2Long = var2Opt.getOrElse(0L)

  if (action == 4.toByte && INPUTS.size >= 2 && OUTPUTS.size >= 3) {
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
  } else if (action == 1.toByte) {
    // Path 1: Batchable Selective Pedersen Opening & Dedicated Per-Bill Payout Verification (T1-03 v0.9.4!)
    //   - Verifies dedicated payout box at `OUTPUTS(payoutOutIdx)` (`pIdx >= 1`, `R4 == SELF.id`, `0` tokens).
    //   - When carrying `billAuthId` (`SELF.tokens.size == 1`), strictly requires `OUTPUTS(0).tokens(1)._2 > INPUTS(0).tokens(1)._2`
    //     (reclaiming `billAuthId` back into the V17 Bank Vault -> 100% mutually exclusive with Action 6 which decrements it!).
    val pIdxOpt  = getVar[Int](3)
    val pIdx     = pIdxOpt.getOrElse(-1)
    val pIdxOk   = pIdxOpt.isDefined && pIdx >= 1 && pIdx < OUTPUTS.size
    val pOut     = if (pIdxOk) OUTPUTS(pIdx) else OUTPUTS(0)
    val pOutTag  = if (pIdxOk) pOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) else Coll[Byte]()
    val safeOpen = if (var2Long > 0L) var2Long else 1L
    val authReclaimedOk = if (SELF.tokens.size >= 1) (
      SELF.tokens.size == 1 &&
      INPUTS(0).tokens.size == 2 &&
      OUTPUTS(0).tokens.size == 2 &&
      OUTPUTS(0).propositionBytes == INPUTS(0).propositionBytes &&
      INPUTS(0).tokens(1)._1 == SELF.tokens(0)._1 &&
      OUTPUTS(0).tokens(1)._1 == SELF.tokens(0)._1 &&
      OUTPUTS(0).tokens(1)._2 > INPUTS(0).tokens(1)._2
    ) else true

    val openedOk =
      shapeValid &&
      var1Opt.isDefined &&
      var2Opt.isDefined &&
      var2Long > 0L &&
      pIdxOk &&
      authReclaimedOk &&
      pOut.propositionBytes != SELF.propositionBytes &&
      pOut.tokens.size == 0 &&
      pOut.value >= var2Long &&
      pOutTag == SELF.id &&
      pedersenC == pedersenH.exp(safeOpen.toBigInt).multiply(var1Pt)

    sigmaProp(openedOk) && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
  } else if (action == 0.toByte) {
    // Path 0: Vault-Co-Signed ZK Confidential Split + Native 24-Bit L1 Range Proofs (T1-06!)
    // INPUTS(0) = V17 Bank Vault (Action 6), INPUTS(1) = this V17 Bill;
    // OUTPUTS(0) = V17 Bank Vault (activeBills + 1, authTokens - 1), OUTPUTS(1) & OUTPUTS(2) = split children!
    val hasAuthTok   = SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L
    val hasCoSplitIo = INPUTS.size >= 2 && INPUTS(1).id == SELF.id && OUTPUTS.size >= 3
    val bankIn       = INPUTS(0)
    val bankOut      = OUTPUTS(0)
    val child0       = if (hasCoSplitIo) OUTPUTS(1) else OUTPUTS(0)
    val child1       = if (hasCoSplitIo) OUTPUTS(2) else OUTPUTS(0)

    val bankCoSpentOk =
      hasAuthTok &&
      hasCoSplitIo &&
      bankIn.tokens.size == 2 &&
      bankIn.tokens(1)._1 == SELF.tokens(0)._1 &&
      bankOut.propositionBytes == bankIn.propositionBytes &&
      bankOut.tokens.size == 2 &&
      bankOut.tokens(0) == bankIn.tokens(0) &&
      bankOut.tokens(1)._1 == bankIn.tokens(1)._1 &&
      bankOut.tokens(1)._2 == bankIn.tokens(1)._2 - 1L

    val c0R4    = child0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val c0R5Opt = child0.R5[GroupElement]
    val c0R6Opt = child0.R6[GroupElement]
    val c0R6    = c0R6Opt.getOrElse(groupGenerator)
    val c0R7    = child0.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
    val c0R8    = child0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
    val c0R9    = child0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

    val c1R4    = child1.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val c1R5Opt = child1.R5[GroupElement]
    val c1R6Opt = child1.R6[GroupElement]
    val c1R6    = c1R6Opt.getOrElse(groupGenerator)
    val c1R7    = child1.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
    val c1R8    = child1.R8[Coll[Byte]].getOrElse(Coll[Byte]())
    val c1R9    = child1.R9[Coll[Byte]].getOrElse(Coll[Byte]())

    val rangeBitsOpt = getVar[Coll[GroupElement]](4)
    val rangeBits    = rangeBitsOpt.getOrElse(Coll[GroupElement]())
    val bitsOk       = rangeBitsOpt.isDefined && rangeBits.size == 48
    val rangeReconOk = if (bitsOk) {
      val b0     = rangeBits.slice(0, 24)
      val b1     = rangeBits.slice(24, 48)
      val recon0 = b0.slice(1, 24).fold(b0(0), { (acc: GroupElement, ci: GroupElement) => acc.multiply(acc).multiply(ci) })
      val recon1 = b1.slice(1, 24).fold(b1(0), { (acc: GroupElement, ci: GroupElement) => acc.multiply(acc).multiply(ci) })
      recon0 == c0R6 && recon1 == c1R6
    } else false

    val splitPreserved =
      shapeValid &&
      bankCoSpentOk &&
      var1Opt.isDefined &&
      bitsOk &&
      rangeReconOk &&
      child0.propositionBytes == SELF.propositionBytes &&
      child1.propositionBytes == SELF.propositionBytes &&
      child0.value + child1.value >= SELF.value &&
      child0.tokens == SELF.tokens &&
      child1.tokens == SELF.tokens &&
      c0R4.size == 33 &&
      c1R4.size == 33 &&
      c0R5Opt.isDefined &&
      c1R5Opt.isDefined &&
      c0R6Opt.isDefined &&
      c1R6Opt.isDefined &&
      c0R7 == houseRing &&
      c1R7 == houseRing &&
      c0R8 == saltedSpec &&
      c1R8 == saltedSpec &&
      c0R9.size >= 72 &&
      c1R9.size >= 72 &&
      pedersenC == c0R6.multiply(c1R6).multiply(var1Pt)

    if (splitPreserved) {
      val bitRangeZk = rangeBits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
        acc && (proveDlog(ci) || proveDlog(ci.multiply(negHu)))
      })
      bitRangeZk && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
    } else {
      sigmaProp(false)
    }
  } else {
    val baseValid = shapeValid && INPUTS(0).id == SELF.id
    val out0      = OUTPUTS(0)
    val var3Opt   = getVar[GroupElement](3)
    val var3Pt    = var3Opt.getOrElse(groupGenerator)

    val out0R4    = out0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val out0R5Opt = out0.R5[GroupElement]
    val out0R5    = out0R5Opt.getOrElse(groupGenerator)
    val out0R6Opt = out0.R6[GroupElement]
    val out0R6    = out0R6Opt.getOrElse(groupGenerator)
    val out0R7    = out0.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
    val out0R8    = out0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
    val out0R9    = out0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

    if (!baseValid) {
      sigmaProp(false)
    } else if (action == 2.toByte) {
      // Path 2: Anonymous 1-of-4 Acceptance House CDS Ring Factoring (`COR` Sigma ring!)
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
      // Path 3: Native Ergo Chaum-Pedersen Viewing-Key Selective-Disclosure Audit (`proveDHTuple`)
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

      val ephemPt = decodePoint(ephemR)
      sigmaProp(unchanged) && proveDHTuple(groupGenerator, ephemPt, var1Pt, var3Pt) && proveDlog(stealthBenefPk)
    } else {
      sigmaProp(false)
    }
  }
}
