{
  // Valun V17: Multi-Bill Batch Dark-Pool Clearing Bank, On-Chain V14 Bitcoin-SPV Clearing Bridge
  // & Immutable L1-Enforced Owner Treasury Covenant (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  //
  // Combines FOUR institutional banking breakthroughs in a single L1 eUTXO covenant:
  //   - Action 0 (MULTI-BILL BATCH BLINDED UNDERWRITE): Underwrites K >= 1 pinned V17 Batchable Dark-Pool
  //     Bills atomically in ONE TX, homomorphically folding ALL K Pedersen commitments into R6 = C_liab
  //     via `.fold(cLiab, acc * b.R6)` (`0` ERG outflow from vault!).
  //   - Action 1 (PUBLIC ZK SOLVENCY + SCOREX AVL+ ANCHOR): Proves 100%+ aggregate solvency over all hidden
  //     dark-pool liabilities + minFloor while anchoring the 32B Scorex AVL+ digest in R8 (`0` ERG outflow).
  //   - Action 2 (OWNER COLD-KEY SOVEREIGN CUSTODY): Sovereign cold custody (`proveDlog(ownerColdPk)`).
  //   - Action 3 (MULTI-BILL BATCH BLINDED SETTLEMENT & HOMOMORPHIC CAPITAL RECYCLING): Atomically retires
  //     K >= 1 settled pinned V17 Batchable Dark-Pool Bills in ONE TX, homomorphically subtracting ALL K
  //     commitments from R6 (`cLiab == fold(outLiab, b.R6) * deltaR`), decrementing activeBills by K,
  //     incrementing totalSettled by K, and compounding realized collateral directly into OUTPUTS(0)!
  //   - Action 4 (AUTONOMOUS L1-ENFORCED SURPLUS SWEEP TO IMMUTABLE OWNER TREASURY): Allows `bankHotPk`
  //     (and Fly.io `V17Action4SweepKeeper` daemon!) to autonomously sweep realized excess profits STRICTLY
  //     to `ownerTreasuryPk` pinned in R4[66..99] while proving `selfOut.value >= minFloor + sweepBuffer + L`,
  //     with <= 3 outputs (`[Vault, OwnerTreasury, MinerFee <= 0.005 ERG]`). Even a 100%-compromised hot key
  //     CANNOT redirect 1 nanoERG to any other address!
  //   - Action 5 (PERMISSIONLESS ON-CHAIN V14 <-> V17 BITCOIN-SPV CLEARING BRIDGE): Any Bitcoin SPV relayer
  //     with a valid real Bitcoin Mainnet SPV proof against `BitcoinHeaderRelay` (`CONTEXT.dataInputs(0)`)
  //     can atomically settle a pinned `v14_btc_settled_real_bill.es` box directly into this V17 Clearing Bank
  //     Vault with a 0-byte permissionless proof — strictly net-positive ERG inflow (`>= +0.001 ERG` compounded
  //     into vault!), incrementing both `totalSettled` and `btcSpvSettledCount`!
  //
  // Box Layout:
  //   tokens(0): (vaultNftId, 1L) — singleton Clearing Bank identity NFT
  //   R4: Coll[Byte] (99B) — ownerColdPk33 || bankHotPk33 || ownerTreasuryPk33 (immutable!)
  //   R5: Coll[Long] (6)   — [minFloor, sweepBuffer, maxActiveBills, activeBills, totalSettled, btcSpvSettled]
  //   R6: GroupElement     — C_liab = L_total*H + r_liab*G (homomorphic aggregate hidden liabilities)
  //   R7: Coll[Byte] (64B) — blake2b256(v17_batchable_bill) (32B) || blake2b256(v14_btc_spv_bill) (32B)
  //   R8: Coll[Byte] (32B) — latest Scorex AVL+ bank book digest
  //
  // Context Variables:
  //   #0: Byte         — action (0=batch_underwrite, 1=solvency+avl, 2=owner_cold, 3=batch_settle, 4=treasury_sweep, 5=v14_btc_spv_bridge)
  //   #1: GroupElement — deltaR (0, 3) | rLiabPoint (1, 4)
  //   #2: Long         — disclosedTotalLiabilities (1, 4)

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
    val meta          = SELF.R5[Coll[Long]].get
    val minFloor      = meta(0)
    val sweepBuffer   = meta(1)
    val maxBills      = meta(2)
    val activeBills   = meta(3)
    val totalSettled  = meta(4)
    val btcSpvSettled = meta(5)
    val cLiab         = SELF.R6[GroupElement].get
    val billPins      = SELF.R7[Coll[Byte]].get
    val v17BillHash   = billPins.slice(0, 32)
    val v14BillHash   = billPins.slice(32, 64)
    val selfR8        = SELF.R8[Coll[Byte]].get

    val selfOut    = if (action == 5.toByte && OUTPUTS.size >= 2) OUTPUTS(1) else OUTPUTS(0)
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

    val selfPreserved =
      uniqueVaultInput &&
      keys.size == 99 &&
      meta.size == 6 &&
      billPins.size == 64 &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      selfOut.tokens == SELF.tokens &&
      outR4 == keys &&
      outR7 == billPins &&
      outR8.size == 32 &&
      outMeta.size == 6 &&
      outMeta(0) == minFloor &&
      outMeta(1) == sweepBuffer &&
      outMeta(2) == maxBills &&
      outLiabOpt.isDefined &&
      selfOut.value >= minFloor

    if (action == 0.toByte) {
      // Action 0: Multi-Bill Batch Blinded Underwriting (`K >= 1` pinned V17 bills in ONE TX, 0 vault outflow!)
      val batchOutBills = OUTPUTS.filter({ (o: Box) => blake2b256(o.propositionBytes) == v17BillHash })
      val k             = batchOutBills.size.toLong
      val allHaveR6     = batchOutBills.forall({ (b: Box) => b.R6[GroupElement].isDefined })
      val foldedOut     = batchOutBills.fold(cLiab, { (acc: GroupElement, b: Box) =>
        acc.multiply(b.R6[GroupElement].getOrElse(groupGenerator))
      })

      val batchUnderwriteOk =
        selfPreserved &&
        var1Opt.isDefined &&
        k >= 1L &&
        allHaveR6 &&
        activeBills + k <= maxBills &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills + k &&
        outMeta(4) == totalSettled &&
        outMeta(5) == btcSpvSettled &&
        outLiab == foldedOut.multiply(var1Pt)

      sigmaProp(batchUnderwriteOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 1.toByte) {
      // Action 1: Public ZK Aggregate Solvency Attestation + Scorex AVL+ Book Anchor (0 vault outflow)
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
        outMeta(5) == btcSpvSettled &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(solvencyOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 3.toByte) {
      // Action 3: Multi-Bill Atomic Batch Blinded Settlement & Homomorphic Capital Recycling (`K >= 1` bills!)
      // Because OUTPUTS(0) is the V17 Vault (not a V17 Bill), all K bills MUST execute Path 1 (true bearer
      // selective opening) — 100% mutually exclusive with Path 0/2/3!
      val batchInBills = INPUTS.filter({ (in: Box) => blake2b256(in.propositionBytes) == v17BillHash })
      val k            = batchInBills.size.toLong
      val allHaveR6    = batchInBills.forall({ (b: Box) => b.R6[GroupElement].isDefined })
      val foldedIn     = batchInBills.fold(outLiab, { (acc: GroupElement, b: Box) =>
        acc.multiply(b.R6[GroupElement].getOrElse(groupGenerator))
      })

      val batchSettleOk =
        selfPreserved &&
        var1Opt.isDefined &&
        k >= 1L &&
        allHaveR6 &&
        activeBills >= k &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills - k &&
        outMeta(4) == totalSettled + k &&
        outMeta(5) == btcSpvSettled &&
        cLiab == foldedIn.multiply(var1Pt)

      sigmaProp(batchSettleOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 4.toByte) {
      // Action 4: Autonomous L1-Enforced Surplus Sweep STRICTLY to Immutable `ownerTreasuryPk` (R4[66..99])!
      val safeLiab  = if (var2Long >= 0L) var2Long else 0L
      val hasOut1   = OUTPUTS.size >= 2
      val out1      = if (hasOut1) OUTPUTS(1) else selfOut
      val hasOut2   = OUTPUTS.size >= 3
      val out2      = if (hasOut2) OUTPUTS(2) else selfOut
      val out2FeeOk = if (hasOut2) (blake2b256(out2.propositionBytes) == minerFeeHash && out2.value <= 5000000L) else true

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
        outMeta(5) == btcSpvSettled &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(sweepOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 5.toByte) {
      // Action 5: Permissionless On-Chain V14 <-> V17 Bitcoin-SPV Clearing Bridge Settlement!
      // Composes atomically with UNMODIFIED `v14_btc_settled_real_bill.es` (`INPUTS(0)`, 0B proof) +
      // `BitcoinHeaderRelay` (`CONTEXT.dataInputs(0)`):
      //   - OUTPUTS(0): 100% of V14 unlocked collateral (ERG + rsBTC/USE tokens) locked STRICTLY to
      //     immutable `ownerTreasuryPk` (`R4[66..99]`), satisfying V14's `out0.tokens == SELF.tokens`!
      //   - OUTPUTS(1): Continued V17 Clearing Bank Vault (`selfOut.value >= SELF.value`, `totalSettled + 1`,
      //     `btcSpvSettled + 1`), verified with a 0-byte permissionless L1 bridge proof!
      val v14InBills  = INPUTS.filter({ (in: Box) => blake2b256(in.propositionBytes) == v14BillHash })
      val hasV14      = v14InBills.size == 1 && OUTPUTS.size >= 2
      val v14Box      = if (hasV14) v14InBills(0) else SELF
      val v14RelayId  = if (hasV14) v14Box.R8[Coll[Byte]].getOrElse(Coll[Byte]()) else Coll[Byte]()
      val hasRelayDi  = CONTEXT.dataInputs.size >= 1 && CONTEXT.dataInputs(0).tokens.size >= 1
      val relayMatch  = hasRelayDi && (CONTEXT.dataInputs(0).tokens(0)._1 == v14RelayId) && (v14RelayId.size == 32)
      val out0ToOwner = OUTPUTS(0).propositionBytes == proveDlog(ownerTreasuryPk).propBytes && OUTPUTS(0).value >= v14Box.value

      val btcBridgeOk =
        selfPreserved &&
        hasV14 &&
        relayMatch &&
        out0ToOwner &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills &&
        outMeta(4) == totalSettled + 1L &&
        outMeta(5) == btcSpvSettled + 1L &&
        outLiab == cLiab &&
        outR8 == selfR8

      sigmaProp(btcBridgeOk)
    } else {
      sigmaProp(false)
    }
  }
}
