{
  // Valun V17 (v2 Ironclad): Multi-Bill Batch Dark-Pool Clearing Bank, Hardened V14 Bitcoin-SPV Clearing Bridge
  // & Immutable L1-Enforced Owner Treasury Covenant (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  // Every issuance requires HEIGHT < maturity <= 2147481487; Action 7 waits maturity + 2160.
  // No zero-block hot-key drain. Action 8 lets only ownerColdPk rotate/pause bankHotPk
  // even with active bills, preserving all reserves, tokens, liabilities and policy.
  // Honest bearer Action 7 exits remain available after rotation. Already issued
  // compromised-hot-key bills can claim <= (2^24 - 1) * 100000 nanoERG each after grace.
  // Keep treasury capital beyond operating float outside this hot-underwriting vault.
  //
  // Hardened against Operation Ironclad findings T1-03, T1-04, T1-05, & T1-06:
  //   - T1-03 (Vault-Originated Bill Auth + Native L1 24-Bit ZK Range Proofs):
  //       * SELF.tokens(0) = (vaultNftId, 1L), SELF.tokens(1) = (billAuthTokenId, supply >= 1L).
  //       * Action 0 dispenses 1 `billAuthTokenId` into EACH of the K spawned V17 bills AND verifies native
  //         Ergo L1 24-bit `allZK` Pedersen range proofs (`var #3`, K*24 GroupElements, unit = 100,000 nanoERG)
  //         for EVERY spawned bill (0 <= v < 1,677.7215 ERG; negative-wrap erasure is impossible on-chain!).
  //       * Action 3 ONLY settles V17 bills carrying `(billAuthTokenId, 1L)` and reclaims ALL K tokens back
  //         into `selfOut.tokens(1)` (`+k`) — unauthenticated dummy bills are unconditionally rejected!
  //   - T1-04 (Anti-Miner-Fee Siphoning + On-Chain 30-Block Cooldown):
  //       * Action 4 enforces `out2.value <= 1,500,000L`, `out1.value >= out2.value * 50L` (miner fee <= 1.96%,
  //         reducing max diversion from 83.33% to <2%), `out1.tokens.size == 0 && out2.tokens.size == 0`,
  //         and a 30-block (~1h) cooldown via `R5(6) = lastSweepHeight` (`HEIGHT >= lastSweepHeight + 30L`).
  //   - T1-05 (Pinned Canonical Relay NFT + Anti-DoS Fee Inflow + Hot-Key Authorization on Action 5):
  //       * `R7` (96B) pins `v17BillHash(32B) || v14BillHash(32B) || canonicalRelayNftId(32B)` immutably!
  //       * Action 5 verifies `relayBox.tokens(0)._1 == canonicalRelayNftId && v14RelayId == canonicalRelayNftId`,
  //         excludes expired Path 2 default claims (`v14MaturityH > HEIGHT`), requires strict positive reserve
  //         growth `selfOut.value >= SELF.value + 1,000,000L`, AND requires `proveDlog(bankHotPk)`!
  //   - T1-06 (Action 6 Co-Signed Bill Split):
  //       * Atomically co-signs `v17_batchable_dark_pool_bill.es` Path 0 splits (`1 -> 2` authenticated bills),
  //         dispensing `-1` `billAuthTokenId`, incrementing `activeBills + 1`, and keeping `C_liab` synchronized!
  //
  // Box Layout:
  //   tokens(0): (vaultNftId, 1L)          — singleton Clearing Bank identity NFT
  //   tokens(1): (billAuthTokenId, supply) — vault-originated bill authentication token pool (>= 1L sentinel)
  //   R4: Coll[Byte] (99B) — ownerColdPk33 || bankHotPk33 || ownerTreasuryPk33 (immutable!)
  //   R5: Coll[Long] (7)   — [minFloor, sweepBuffer, maxActiveBills, activeBills, totalSettled, btcSpvSettled, lastSweepHeight]
  //   R6: GroupElement     — C_liab = L_total*H + r_liab*G (homomorphic aggregate hidden liabilities)
  //   R7: Coll[Byte] (96B) — v17BillHash(32B) || v14BillHash(32B) || canonicalRelayNftId(32B)
  //   R8: Coll[Byte] (32B) — latest Scorex AVL+ bank book digest
  //
  // Context Variables:
  //   #0: Byte               — action (0=batch_underwrite, 1=solvency+avl, 2=owner_cold, 3=batch_settle,
  //                                    4=treasury_sweep, 5=v14_btc_spv_bridge, 6=co_signed_bill_split, 8=rotate_hot)
  //   #1: GroupElement       — deltaR (0, 3, 6) | rLiabPoint (1, 4)
  //   #2: Long               — disclosedTotalLiabilities (1, 4)
  //   #3: Coll[GroupElement] — K * 24 MSB-first bit commitments (action 0 native L1 range proofs!)

  val pedersenH     = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val negHu         = decodePoint(fromBase16("0369419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434"))

  // All callers check the digit count before splitting or reconstructing.
  def reconstruct24(bits: Coll[GroupElement]) = bits.slice(1, bits.size).fold(bits(0), {
    (acc: GroupElement, ci: GroupElement) => acc.multiply(acc).multiply(ci)
  })

  // Both issuance and splitting require every bit's native L1 COR proof.
  def rangeZk(bits: Coll[GroupElement]) = bits.fold(sigmaProp(true), {
    (acc: SigmaProp, ci: GroupElement) =>
      acc && (proveDlog(ci) || proveDlog(ci.multiply(negHu)))
  })

  val minerFeeHash  = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val sweepCooldown = 30L
  val action        = getVar[Byte](0).getOrElse((-1).toByte)

  val keys            = SELF.R4[Coll[Byte]].get
  val ownerColdPk     = decodePoint(keys.slice(0, 33))
  val bankHotPk       = decodePoint(keys.slice(33, 66))
  val ownerTreasuryPk = decodePoint(keys.slice(66, 99))
  val hasTwoTokens    = SELF.tokens.size == 2 && SELF.tokens(0)._2 == 1L && SELF.tokens(1)._2 >= 1L
  val vaultNftId      = SELF.tokens(0)._1
  val billAuthId      = if (hasTwoTokens) SELF.tokens(1)._1 else vaultNftId
  val authSupplyIn    = if (hasTwoTokens) SELF.tokens(1)._2 else 0L

  val uniqueVaultInput = INPUTS.filter({ (in: Box) =>
    in.tokens.size > 0 && in.tokens(0)._1 == vaultNftId
  }).size == 1

  if (action == 2.toByte) {
    // Cold custody is available immediately when activeBills == 0L, or after a 43,200-block (~60-day)
    // vault inactivity window (> max 21,600 tenor + 2,160 Action 7 grace) to prevent lost-r bricking.
    val coldMeta = SELF.R5[Coll[Long]].get
    val abandonedOk = coldMeta(3) > 0L && HEIGHT.toLong >= SELF.creationInfo._1.toLong + 43200L
    sigmaProp(uniqueVaultInput && keys.size == 99 && (coldMeta(3) == 0L || abandonedOk)) && proveDlog(ownerColdPk)
  } else if (action == 8.toByte) {
    if (OUTPUTS.size >= 1) {
      val out = OUTPUTS(0)
      val outKeysOpt = out.R4[Coll[Byte]]
      val outKeys = outKeysOpt.getOrElse(Coll[Byte]())
      val newHotOk = if (outKeys.size == keys.size) {
        val nh = outKeys.slice(33, 66)
        (nh(0) == 2.toByte || nh(0) == 3.toByte) && decodePoint(nh).getEncoded == nh
      } else false
      val rotateOk = uniqueVaultInput && SELF.R5[Coll[Long]].get(3) >= 0L &&
        keys.size == 99 && outKeysOpt.isDefined && outKeys.size == keys.size &&
        outKeys.slice(0, 33) == keys.slice(0, 33) && outKeys.slice(66, 99) == keys.slice(66, 99) &&
        newHotOk &&
        out.propositionBytes == SELF.propositionBytes && out.value >= SELF.value &&
        out.tokens == SELF.tokens && out.R5[Coll[Long]] == SELF.R5[Coll[Long]] &&
        out.R6[GroupElement] == SELF.R6[GroupElement] && out.R7[Coll[Byte]] == SELF.R7[Coll[Byte]] &&
        out.R8[Coll[Byte]] == SELF.R8[Coll[Byte]]
      sigmaProp(rotateOk) && proveDlog(ownerColdPk)
    } else sigmaProp(false)
  } else {
    val meta            = SELF.R5[Coll[Long]].get
    val minFloor        = meta(0)
    val sweepBuffer     = meta(1)
    val maxBills        = meta(2)
    val activeBills     = meta(3)
    val totalSettled    = meta(4)
    val btcSpvSettled   = meta(5)
    val lastSweepHeight = meta(6)
    val cLiab           = SELF.R6[GroupElement].get
    val billPins        = SELF.R7[Coll[Byte]].get
    val v17BillHash     = billPins.slice(0, 32)
    val v14BillHash     = billPins.slice(32, 64)
    val canonicalRelay  = billPins.slice(64, 96)
    val selfR8          = SELF.R8[Coll[Byte]].get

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

    def authBill(b: Box) =
      b.tokens.size == 1 && b.tokens(0)._1 == billAuthId && b.tokens(0)._2 == 1L

    // Exact equality enforces all seven slots, including the immutable policy.
    def okMeta(counters: Coll[Long]) =
      outMeta == meta.slice(0, 3) ++ counters

    val selfTokensBaseOk =
      hasTwoTokens &&
      selfOut.tokens.size == 2 &&
      selfOut.tokens(0) == SELF.tokens(0) &&
      selfOut.tokens(1)._1 == billAuthId &&
      selfOut.tokens(1)._2 >= 1L

    val selfPreserved =
      uniqueVaultInput &&
      selfTokensBaseOk &&
      keys.size == 99 &&
      meta.size == 7 &&
      billPins.size == 96 &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      outR4 == keys &&
      outR7 == billPins &&
      outR8.size == 32 &&
      outLiabOpt.isDefined &&
      selfOut.value >= minFloor

    if (action == 0.toByte) {
      // Action 0: Multi-Bill Batch Blinded Underwriting with Auth Tokens + Native 24-Bit L1 Range Proofs (T1-03!)
      val batchOutBills = OUTPUTS.filter({ (o: Box) => blake2b256(o.propositionBytes) == v17BillHash })
      val k             = batchOutBills.size.toLong
      val allHaveR6     = batchOutBills.forall({ (b: Box) => b.R6[GroupElement].isDefined })
      val allAuthTok    = batchOutBills.forall({ (b: Box) => authBill(b) })
      val allMatureOk = batchOutBills.forall({ (b: Box) =>
        val termsOpt = b.R8[Coll[Byte]]
        val terms = termsOpt.getOrElse(Coll[Byte]())
        val mat = if (terms.size == 32) byteArrayToLong(terms.slice(0, 8)) else 0L
        termsOpt.isDefined && terms.size == 32 && mat > HEIGHT.toLong && mat <= HEIGHT.toLong + 21600L && mat <= 2147481487L
      })
      val foldedOut     = batchOutBills.fold(cLiab, { (acc: GroupElement, b: Box) =>
        acc.multiply(b.R6[GroupElement].getOrElse(groupGenerator))
      })

      val rangeBitsOpt = getVar[Coll[GroupElement]](3)
      val rangeBits    = rangeBitsOpt.getOrElse(Coll[GroupElement]())
      val bitsSizeOk   = rangeBitsOpt.isDefined && batchOutBills.size >= 1 && batchOutBills.size <= 8 && rangeBits.size == batchOutBills.size * 24
      val allRangedOk  = if (bitsSizeOk) {
        batchOutBills.indices.forall({ (idx: Int) =>
          val bSlice = rangeBits.slice(idx * 24, (idx + 1) * 24)
          val recon  = reconstruct24(bSlice)
          recon == batchOutBills(idx).R6[GroupElement].getOrElse(groupGenerator)
        })
      } else false

      val freeRes = selfOut.value - minFloor
      val bigSolvent = freeRes >= (activeBills + k) * 1677721500000L
      val surpBitsOpt = getVar[Coll[GroupElement]](4)
      val surpBits = surpBitsOpt.getOrElse(Coll[GroupElement]())
      val rSumOpt = getVar[GroupElement](5)
      val rSumPt = rSumOpt.getOrElse(groupGenerator)
      val freeQuant = (freeRes / 100000L) * 100000L
      val surpOk = if (bigSolvent) true else (
        freeRes >= 0L && surpBitsOpt.isDefined && surpBits.size == 29 && rSumOpt.isDefined &&
        outLiab.multiply(reconstruct24(surpBits)) == pedersenH.exp(freeQuant.toBigInt).multiply(rSumPt)
      )

      val batchUnderwriteOk =
        selfPreserved &&
        var1Opt.isDefined &&
        k >= 1L &&
        allHaveR6 &&
        allAuthTok &&
        allMatureOk &&
        bitsSizeOk &&
        allRangedOk &&
        surpOk &&
        selfOut.tokens(1)._2 == authSupplyIn - k &&
        activeBills + k <= maxBills &&
        selfOut.value >= SELF.value &&
        okMeta(Coll(activeBills + k, totalSettled, btcSpvSettled, lastSweepHeight)) &&
        outLiab == foldedOut.multiply(var1Pt)

      if (batchUnderwriteOk) {
        val surpZk = if (bigSolvent) sigmaProp(true) else (rangeZk(surpBits) && proveDlog(rSumPt))
        rangeZk(rangeBits) && surpZk && proveDlog(var1Pt) && proveDlog(bankHotPk)
      } else {
        sigmaProp(false)
      }
    } else if (action == 1.toByte) {
      // Action 1: Public ZK Aggregate Solvency Attestation + Scorex AVL+ Book Anchor (0 vault outflow)
      val safeLiab = if (var2Long >= 0L) var2Long else 0L
      val solvencyOk =
        selfPreserved &&
        selfOut.tokens == SELF.tokens &&
        var1Opt.isDefined &&
        var2Opt.isDefined &&
        var2Long >= 0L &&
        SELF.value >= var2Long + minFloor &&
        selfOut.value >= SELF.value &&
        okMeta(Coll(activeBills, totalSettled, btcSpvSettled, lastSweepHeight)) &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(solvencyOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 3.toByte) {
      // Action 3: Authenticated Multi-Bill Atomic Batch Blinded Settlement & Capital Recycling (T1-03!)
      val batchInBills = INPUTS.filter({ (in: Box) =>
        blake2b256(in.propositionBytes) == v17BillHash &&
        authBill(in)
      })
      val allV17In = INPUTS.filter({ (in: Box) => blake2b256(in.propositionBytes) == v17BillHash })
      val k         = batchInBills.size.toLong
      val allHaveR6 = batchInBills.forall({ (b: Box) => b.R6[GroupElement].isDefined })
      val foldedIn  = batchInBills.fold(outLiab, { (acc: GroupElement, b: Box) =>
        acc.multiply(b.R6[GroupElement].getOrElse(groupGenerator))
      })

      val batchSettleOk =
        selfPreserved &&
        var1Opt.isDefined &&
        k >= 1L &&
        batchInBills.size == allV17In.size &&
        allHaveR6 &&
        selfOut.tokens(1)._2 == authSupplyIn + k &&
        activeBills >= k &&
        selfOut.value >= SELF.value &&
        okMeta(Coll(activeBills - k, totalSettled + k, btcSpvSettled, lastSweepHeight)) &&
        cLiab == foldedIn.multiply(var1Pt)

      sigmaProp(batchSettleOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 4.toByte) {
      // Action 4: Hardened L1-Enforced Surplus Sweep (T1-04: <=1.96% miner fee ratio + 30-block cooldown!)
      val safeLiab  = if (var2Long >= 0L) var2Long else 0L
      val hasOut1   = OUTPUTS.size >= 2
      val out1      = if (hasOut1) OUTPUTS(1) else selfOut
      val hasOut2   = OUTPUTS.size >= 3
      val out2      = if (hasOut2) OUTPUTS(2) else selfOut
      val out2FeeOk = if (hasOut2) (
        blake2b256(out2.propositionBytes) == minerFeeHash &&
        out2.tokens.size == 0 &&
        out2.value > 0L &&
        out2.value <= 1500000L &&
        out1.value >= out2.value * 50L
      ) else true

      val sweepOk =
        selfPreserved &&
        selfOut.tokens == SELF.tokens &&
        var1Opt.isDefined &&
        var2Opt.isDefined &&
        var2Long >= 0L &&
        hasOut1 &&
        OUTPUTS.size <= 3 &&
        out2FeeOk &&
        out1.propositionBytes == proveDlog(ownerTreasuryPk).propBytes &&
        out1.tokens.size == 0 &&
        out1.value >= 1000000L &&
        selfOut.value >= minFloor + sweepBuffer + var2Long &&
        HEIGHT.toLong >= lastSweepHeight + sweepCooldown &&
        okMeta(Coll(activeBills, totalSettled, btcSpvSettled, HEIGHT.toLong)) &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(sweepOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 5.toByte) {
      // Action 5: Hardened V14 <-> V17 Bitcoin-SPV Clearing Bridge Settlement (T1-05!)
      //   - Pins canonicalRelayNftId immutably in R7[64..96]
      //   - Excludes expired Path 2 default claims (v14MaturityH > HEIGHT)
      //   - Requires strict positive ERG fee inflow (`selfOut.value >= SELF.value + 1,000,000L`)
      //   - Requires `proveDlog(bankHotPk)` eliminating permissionless box-mutation DoS & Path 3 forgery!
      val v14InBills  = INPUTS.filter({ (in: Box) => blake2b256(in.propositionBytes) == v14BillHash })
      val hasV14      = v14InBills.size == 1 && OUTPUTS.size >= 2
      val v14Box      = if (hasV14) v14InBills(0) else SELF
      val v14Terms    = if (hasV14) v14Box.R5[Coll[Long]].getOrElse(Coll[Long]()) else Coll[Long]()
      val v14UnexpOk  = v14Terms.size == 5 && HEIGHT.toLong < v14Terms(3)
      val v14RelayId  = if (hasV14) v14Box.R8[Coll[Byte]].getOrElse(Coll[Byte]()) else Coll[Byte]()
      val hasRelayDi  = CONTEXT.dataInputs.size >= 1 && CONTEXT.dataInputs(0).tokens.size >= 1
      val relayMatch  =
        hasRelayDi &&
        v14RelayId == canonicalRelay &&
        CONTEXT.dataInputs(0).tokens(0)._1 == canonicalRelay &&
        CONTEXT.dataInputs(0).tokens(0)._2 == 1L
      val v14Hashes   = if (hasV14) v14Box.R7[Coll[Byte]].getOrElse(Coll[Byte]()) else Coll[Byte]()
      val out0ToDebtor =
        v14Hashes.size == 64 &&
        blake2b256(OUTPUTS(0).propositionBytes) == v14Hashes.slice(0, 32) &&
        OUTPUTS(0).value >= v14Box.value

      val btcBridgeOk =
        selfPreserved &&
        selfOut.tokens == SELF.tokens &&
        hasV14 &&
        v14UnexpOk &&
        relayMatch &&
        out0ToDebtor &&
        selfOut.value >= SELF.value + 1000000L &&
        okMeta(Coll(activeBills, totalSettled + 1L, btcSpvSettled + 1L, lastSweepHeight)) &&
        outLiab == cLiab &&
        outR8 == selfR8

      sigmaProp(btcBridgeOk) && proveDlog(bankHotPk)
    } else if (action == 6.toByte) {
      // Action 6: Hardened Co-Signed V17 Bill Split (T1-03 & T1-06 v0.9.4!):
      //   - Enforces OUTPUTS.size <= 4 (vault + child0 + child1 + optional fee; blocks extra Path 1 payout boxes!)
      //   - Enforces global billAuthId conservation across ALL OUTPUTS (`totalAuthOut == authSupplyIn + 1L`)
      //   - Enforces 48x native L1 24-bit COR Pedersen range proofs (`var #4`) DIRECTLY inside V17 Bank Action 6
      //     so child0 & child1 can NEVER carry negative-wrap commitments even if INPUTS(1) attempts cross-action desync!
      val hasSplitIo = INPUTS.size >= 2 && INPUTS(0).id == SELF.id && OUTPUTS.size >= 3 && OUTPUTS.size <= 4
      val inBill     = if (hasSplitIo) INPUTS(1) else SELF
      val child0     = if (hasSplitIo) OUTPUTS(1) else selfOut
      val child1     = if (hasSplitIo) OUTPUTS(2) else selfOut
      val totalAuthOut = OUTPUTS.flatMap({ (o: Box) => o.tokens }).fold(0L, { (acc: Long, t: (Coll[Byte], Long)) =>
        if (t._1 == billAuthId) acc + t._2 else acc
      })
      val splitAuthOk =
        hasSplitIo &&
        blake2b256(inBill.propositionBytes) == v17BillHash &&
        authBill(inBill) &&
        blake2b256(child0.propositionBytes) == v17BillHash &&
        blake2b256(child1.propositionBytes) == v17BillHash &&
        child0.tokens == inBill.tokens &&
        child1.tokens == inBill.tokens &&
        selfOut.tokens(1)._2 == authSupplyIn - 1L &&
        totalAuthOut == authSupplyIn + 1L

      val inC    = inBill.R6[GroupElement].getOrElse(groupGenerator)
      val c0     = child0.R6[GroupElement].getOrElse(groupGenerator)
      val c1     = child1.R6[GroupElement].getOrElse(groupGenerator)
      val rangeBitsOpt = getVar[Coll[GroupElement]](4)
      val rangeBits    = rangeBitsOpt.getOrElse(Coll[GroupElement]())
      val bitsOk       = rangeBitsOpt.isDefined && rangeBits.size == 48
      val rangeReconOk = if (bitsOk) {
        val b0     = rangeBits.slice(0, 24)
        val b1     = rangeBits.slice(24, 48)
        val recon0 = reconstruct24(b0)
        val recon1 = reconstruct24(b1)
        recon0 == c0 && recon1 == c1
      } else false

      val homOk  =
        inBill.R6[GroupElement].isDefined &&
        child0.R6[GroupElement].isDefined &&
        child1.R6[GroupElement].isDefined &&
        bitsOk &&
        rangeReconOk &&
        inC == c0.multiply(c1).multiply(var1Pt) &&
        cLiab == outLiab.multiply(var1Pt)

      val coSplitOk =
        selfPreserved &&
        var1Opt.isDefined &&
        splitAuthOk &&
        homOk &&
        activeBills + 1L <= maxBills &&
        selfOut.value >= SELF.value &&
        okMeta(Coll(activeBills + 1L, totalSettled, btcSpvSettled, lastSweepHeight))

      if (coSplitOk) {
        rangeZk(rangeBits) && proveDlog(var1Pt) && proveDlog(bankHotPk)
      } else {
        sigmaProp(false)
      }
    } else if (action == 7.toByte && INPUTS.size >= 2 && OUTPUTS.size >= 3) {
      // Unilateral settlement. Only the bill deposit and optional bearer input fund fees.
      // Var 1 = rG, var 2 = v. Both scripts verify the same opening and bearer.
      val bill = INPUTS(1)
      val payout = OUTPUTS(1)
      val fee = OUTPUTS(2)
      val bearer = bill.R5[GroupElement].get
      val commitment = bill.R6[GroupElement].get
      val terms = bill.R8[Coll[Byte]].get
      val maturity = if (terms.size == 32) byteArrayToLong(terms.slice(0, 8)) else 0L
      val recipient = proveDlog(bearer).propBytes
      val escapeOk =
        selfPreserved &&
        INPUTS(0).id == SELF.id &&
        (INPUTS.size == 2 || (INPUTS.size == 3 && INPUTS(2).tokens.size == 0 &&
          INPUTS(2).propositionBytes == recipient)) &&
        blake2b256(bill.propositionBytes) == v17BillHash &&
        authBill(bill) &&
        selfOut.tokens(1)._2 == authSupplyIn + 1L &&
        maturity > 0L && maturity <= HEIGHT.toLong - 2160L &&
        var1Opt.isDefined && var2Long > 0L &&
        commitment == pedersenH.exp(var2Long.toBigInt).multiply(var1Pt) &&
        cLiab == outLiab.multiply(commitment) &&
        activeBills > 0L && okMeta(Coll(activeBills - 1L, totalSettled + 1L, btcSpvSettled, lastSweepHeight)) &&
        outR8 == selfR8 &&
        SELF.value - selfOut.value == var2Long && selfOut.value >= 2000000L &&
        payout.value == var2Long && payout.propositionBytes == recipient &&
        blake2b256(fee.propositionBytes) == minerFeeHash &&
        fee.value > 0L && fee.value <= 1500000L &&
        (OUTPUTS.size == 3 || (OUTPUTS.size == 4 && OUTPUTS(3).propositionBytes == recipient)) &&
        OUTPUTS.slice(1, OUTPUTS.size).forall({ (o: Box) =>
          o.tokens.size == 0 && !(o.R4[Coll[Byte]].isDefined)
        })

      sigmaProp(escapeOk) && proveDlog(bearer) && proveDlog(var1Pt)
    } else {
      sigmaProp(false)
    }
  }
}
