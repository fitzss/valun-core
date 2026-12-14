{
  // Valun V16: Unified Autonomous Dark-Pool Clearing Bank & L1-Enforced Owner Treasury Covenant!
  //
  // Solves BOTH the capital-lifecycle gap and the off-chain treasury-routing trust gap in ONE
  // unmodified Ergo 6.0.8 L1 Sigma covenant:
  //   - Action 0 (BLINDED UNDERWRITE): Spawns pinned V15 Dark-Pool Bill at OUTPUTS(1) &
  //     homomorphically adds its hidden Pedersen commitment C_newBill into R6 = C_liab.
  //   - Action 1 (PUBLIC ZK SOLVENCY + AVL+ ANCHOR): Proves 100%+ solvency over ALL hidden
  //     dark-pool liabilities + minFloor while anchoring the 32B Scorex AVL+ book root in R8 (0 outflow).
  //   - Action 2 (OWNER COLD-KEY CONTROL): Sovereign cold custody (`proveDlog(ownerColdPk)`).
  //   - Action 3 (BLINDED SETTLEMENT & CAPITAL RECYCLING): Atomically consumes a settled pinned
  //     V15 Dark-Pool Bill (`otherIn`), homomorphically SUBTRACTS its Pedersen commitment from R6
  //     (`C_liab_in == C_liab_out * C_settled * deltaR`), decrements activeBills, increments
  //     totalSettled, and compounds realized revenue into SELF (`selfOut.value >= SELF.value`).
  //   - Action 4 (AUTONOMOUS L1-ENFORCED SURPLUS SWEEP TO IMMUTABLE OWNER TREASURY):
  //     Allows `bankHotPk` to autonomously sweep realized excess profits directly to the immutable
  //     `ownerTreasuryPk` pinned in R4[66..99] — ONLY if a live ZK solvency proof proves
  //     `selfOut.value >= minFloor + sweepBufferFloor + disclosedLiab`, `OUTPUTS(1)` is locked
  //     STRICTLY to `proveDlog(ownerTreasuryPk).propBytes`, and zero unauthorized outputs exist!
  //
  // Box Layout:
  //   tokens(0): (vaultNftId, 1L) — singleton Dark-Pool Clearing Bank identity NFT
  //   R4: Coll[Byte]   (99B) — ownerColdPk33 || bankHotPk33 || ownerTreasuryPk33 (immutable!)
  //   R5: Coll[Long]   (5)   — [minReserveFloor, sweepBufferFloor, maxActiveBills, activeBills, totalSettled]
  //   R6: GroupElement       — C_liab = L_total*H + r_liab*G (homomorphic aggregate hidden liabilities)
  //   R7: Coll[Byte]   (32B) — blake2b256(v15_zk_dark_pool_bill.ergoTree) (immutable bill pin)
  //   R8: Coll[Byte]   (32B) — latest Scorex AVL+ bank book digest
  //
  // Context Variables:
  //   #0: Byte         — action (0=underwrite, 1=solvency+avl, 2=owner_cold, 3=settle_recycle, 4=treasury_sweep)
  //   #1: GroupElement — deltaR (actions 0, 3) | rLiabPoint (actions 1, 4)
  //   #2: Long         — disclosedTotalLiabilities (actions 1, 4)

  val pedersenH    = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val minerFeeHash = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val action       = getVar[Byte](0).getOrElse((-1).toByte)

  val keys            = SELF.R4[Coll[Byte]].get
  val ownerColdPk     = decodePoint(keys.slice(0, 33))
  val bankHotPk       = decodePoint(keys.slice(33, 66))
  val ownerTreasuryPk = decodePoint(keys.slice(66, 99))
  val vaultNftId      = SELF.tokens(0)._1

  val uniqueVaultInput = INPUTS.filter({ (in: Box) =>
    in.tokens.size > 0 && in.tokens(0)._1 == vaultNftId
  }).size == 1

  if (action == 2.toByte) {
    // Action 2: Owner Cold-Key Sovereign Custody (deposit, upgrade, emergency exit)
    sigmaProp(uniqueVaultInput && keys.size == 99) && proveDlog(ownerColdPk)
  } else {
    val meta         = SELF.R5[Coll[Long]].get
    val minFloor     = meta(0)
    val sweepBuffer  = meta(1)
    val maxBills     = meta(2)
    val activeBills  = meta(3)
    val totalSettled = meta(4)
    val cLiab        = SELF.R6[GroupElement].get
    val v15BillHash  = SELF.R7[Coll[Byte]].get

    // In Action 3 (Atomic V15 Path 1 Settlement + Capital Recycling), OUTPUTS(0) is the plain-P2PK
    // counterparty settlement payout (`value >= openedValue`, zero registers so Scala ergo-6.0.8
    // `v15_zk_dark_pool_bill.es` `out0.R5[GroupElement]` evaluates cleanly to None!) and OUTPUTS(1)
    // is the continued V16 Vault. In Actions 0/1/4, OUTPUTS(0) is the continued V16 Vault.
    val selfOut    = if (action == 3.toByte && OUTPUTS.size >= 2) OUTPUTS(1) else OUTPUTS(0)
    val outR4      = selfOut.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val outMeta    = selfOut.R5[Coll[Long]].getOrElse(Coll[Long]())
    val outLiabOpt = selfOut.R6[GroupElement]
    val outLiab    = outLiabOpt.getOrElse(groupGenerator)
    val outR7      = selfOut.R7[Coll[Byte]].getOrElse(Coll[Byte]())
    val outR8      = selfOut.R8[Coll[Byte]].getOrElse(Coll[Byte]())

    val var1Opt    = getVar[GroupElement](1)
    val var1Pt     = var1Opt.getOrElse(groupGenerator)
    val var2Opt    = getVar[Long](2)
    val var2Long   = var2Opt.getOrElse(-1L)

    val hasOut1    = OUTPUTS.size >= 2
    val out1       = if (hasOut1) OUTPUTS(1) else selfOut
    val out1Copt   = out1.R6[GroupElement]
    val out1C      = out1Copt.getOrElse(groupGenerator)
    val hasOut2    = OUTPUTS.size >= 3
    val out2       = if (hasOut2) OUTPUTS(2) else selfOut
    val out2FeeOk  = if (hasOut2) (blake2b256(out2.propositionBytes) == minerFeeHash && out2.value <= 5000000L) else true

    val hasIn2     = INPUTS.size >= 2
    val otherIn    = if (hasIn2) (if (INPUTS(0).id == SELF.id) INPUTS(1) else INPUTS(0)) else SELF
    val inBillCopt = otherIn.R6[GroupElement]
    val inBillC    = inBillCopt.getOrElse(groupGenerator)

    val selfPreserved =
      uniqueVaultInput &&
      keys.size == 99 &&
      meta.size == 5 &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      selfOut.tokens == SELF.tokens &&
      outR4 == keys &&
      outR7 == v15BillHash &&
      outR8.size == 32 &&
      outMeta.size == 5 &&
      outMeta(0) == minFloor &&
      outMeta(1) == sweepBuffer &&
      outMeta(2) == maxBills &&
      outLiabOpt.isDefined &&
      selfOut.value >= minFloor

    if (action == 0.toByte) {
      // Action 0: Homomorphic Blinded Underwriting (`0 -> 1` active hidden bills)
      val underwriteOk =
        selfPreserved &&
        var1Opt.isDefined &&
        hasOut1 &&
        out1Copt.isDefined &&
        activeBills < maxBills &&
        blake2b256(out1.propositionBytes) == v15BillHash &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills + 1L &&
        outMeta(4) == totalSettled &&
        outLiab == cLiab.multiply(out1C).multiply(var1Pt)

      sigmaProp(underwriteOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 1.toByte) {
      // Action 1: Public ZK Aggregate Solvency Attestation + Scorex AVL+ Book Anchor (0 ERG outflow)
      val safeLiab = if (var2Long >= 0L) var2Long else 0L
      val solvencyOk =
        selfPreserved &&
        var1Opt.isDefined &&
        var2Opt.isDefined &&
        var2Long >= 0L &&
        SELF.value >= var2Long + minFloor &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills &&
        outMeta(4) == totalSettled &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(solvencyOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 3.toByte) {
      // Action 3: Blinded Settlement & Dark-Pool Capital Recycling (`1 -> 0` active hidden bills)
      // Atomically consumes a settled pinned V15 Bill (`otherIn`), subtracts its commitment from R6
      // (`cLiab == outLiab * inBillC * deltaR`), and compounds proceeds (`selfOut.value >= SELF.value`).
      val settleOk =
        selfPreserved &&
        var1Opt.isDefined &&
        hasIn2 &&
        hasOut1 &&
        inBillCopt.isDefined &&
        activeBills > 0L &&
        blake2b256(otherIn.propositionBytes) == v15BillHash &&
        blake2b256(OUTPUTS(0).propositionBytes) != v15BillHash &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills - 1L &&
        outMeta(4) == totalSettled + 1L &&
        cLiab == outLiab.multiply(inBillC).multiply(var1Pt)

      sigmaProp(settleOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 4.toByte) {
      // Action 4: Autonomous L1-Enforced Surplus Sweep to Immutable `ownerTreasuryPk` (R4[66..99])!
      // Bank hot key can autonomously sweep realized profits ONLY to `ownerTreasuryPk`, ONLY while
      // proving 100%+ ZK solvency over `minFloor + sweepBuffer + disclosedLiab`, with <= 3 outputs
      // (`[Vault, OwnerTreasury, MinerFee]`). Even a compromised hot key CANNOT redirect 1 nanoERG!
      val safeLiab = if (var2Long >= 0L) var2Long else 0L
      val sweepOk =
        selfPreserved &&
        var1Opt.isDefined &&
        var2Opt.isDefined &&
        var2Long >= 0L &&
        hasOut1 &&
        OUTPUTS.size <= 3 &&
        out2FeeOk &&
        out1.propositionBytes == proveDlog(ownerTreasuryPk).propBytes &&
        out1.value >= 1000000L &&
        selfOut.value >= minFloor + sweepBuffer + var2Long &&
        outMeta(3) == activeBills &&
        outMeta(4) == totalSettled &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(sweepOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else {
      sigmaProp(false)
    }
  }
}
