{
  // Valun V16 (v2 Ironclad): Unified Autonomous Dark-Pool Clearing Bank & L1-Enforced Owner Treasury Covenant
  // Issuance requires HEIGHT < maturity <= 2147481487; Action 7 waits maturity + 2160.
  // No zero-block hot-key drain. Action 8 lets only ownerColdPk rotate/pause bankHotPk
  // even with active bills, preserving all reserves, tokens, liabilities and policy.
  // Honest bearer Action 7 exits remain available after rotation. Already issued
  // compromised-hot-key bills can claim <= (2^24 - 1) * 100000 nanoERG each after grace.
  // Keep treasury capital beyond operating float outside this hot-underwriting vault.
  //
  // Hardened against Operation Ironclad findings T1-03 & T1-04:
  //   - T1-03 (Vault-Originated Bill Auth + Native L1 24-Bit ZK Range Proof):
  //       * SELF.tokens(0) = (vaultNftId, 1L), SELF.tokens(1) = (billAuthTokenId, remainingSupply >= 1L).
  //       * Action 0 dispenses exactly 1 `billAuthTokenId` into the newly underwritten bill `OUTPUTS(1)`
  //         AND verifies a native Ergo L1 24-bit `allZK` Pedersen range proof (`var #3`, unit = 100,000 nanoERG)
  //         on `out1.R6`, proving `0 <= v < 1,677.7215 ERG` in zero knowledge (blocks negative-wrap erasure!).
  //       * Action 3 ONLY accepts a settled bill holding `(billAuthTokenId, 1L)` and reclaims the token back
  //         into `selfOut.tokens(1)` — making unauthenticated fake-bill liability erasure mathematically impossible!
  //   - T1-04 (Anti-Miner-Fee Siphoning + On-Chain Cooldown):
  //       * Action 4 tightens miner fee cap to `<= 1,500,000 nanoERG` (`0.0015 ERG`), enforces proportional
  //         treasury-to-fee ratio `out1.value >= out2.value * 50L` (fee <= 1.96% of outflow, >= 0.05 ERG min sweep),
  //         enforces `out1.tokens.size == 0 && out2.tokens.size == 0`, and enforces a 30-block (~1h) on-chain
  //         cooldown via `R5(5) = lastSweepHeight` (`HEIGHT >= lastSweepHeight + 30L`).
  //
  // Box Layout:
  //   tokens(0): (vaultNftId, 1L)           — singleton Dark-Pool Clearing Bank identity NFT
  //   tokens(1): (billAuthTokenId, supply)  — vault-originated bill authentication token pool (>= 1L sentinel)
  //   R4: Coll[Byte]   (99B) — ownerColdPk33 || bankHotPk33 || ownerTreasuryPk33 (immutable!)
  //   R5: Coll[Long]   (6)   — [minReserveFloor, sweepBufferFloor, maxActiveBills, activeBills, totalSettled, lastSweepHeight]
  //   R6: GroupElement       — C_liab = L_total*H + r_liab*G (homomorphic aggregate hidden liabilities)
  //   R7: Coll[Byte]   (32B) — blake2b256(v15_zk_dark_pool_bill.ergoTree) (immutable bill pin)
  //   R8: Coll[Byte]   (32B) — latest Scorex AVL+ bank book digest
  //
  // Context Variables:
  //   #0: Byte               — action (0=underwrite, 1=solvency+avl, 2=owner_cold, 3=settle_recycle, 4=treasury_sweep, 8=rotate_hot)
  //   #1: GroupElement       — deltaR (actions 0, 3) | rLiabPoint (actions 1, 4)
  //   #2: Long               — disclosedTotalLiabilities (actions 1, 4)
  //   #3: Coll[GroupElement] — 24 MSB-first bit commitments proving `0 <= v_bill < 2^24 * 100,000` (action 0)

  val pedersenH     = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val negHu         = decodePoint(fromBase16("0369419fdf4bb8846fd3a8f3b1774f0be089e0a3067b14d38471c80ad1b8a5d434"))

  // All callers check the digit count before splitting or reconstructing.
  def reconstruct24(bits: Coll[GroupElement]) = bits.slice(1, 24).fold(bits(0), {
    (acc: GroupElement, ci: GroupElement) => acc.multiply(acc).multiply(ci)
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
    // Cold custody is available only after all bearer obligations are retired.
    val coldMeta = SELF.R5[Coll[Long]].get
    sigmaProp(uniqueVaultInput && keys.size == 99 && coldMeta(3) == 0L) && proveDlog(ownerColdPk)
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
    val lastSweepHeight = meta(5)
    val cLiab           = SELF.R6[GroupElement].get
    val v15BillHash     = SELF.R7[Coll[Byte]].get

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

    val hasIn2     = INPUTS.size >= 2
    val otherIn    = if (hasIn2) (if (INPUTS(0).id == SELF.id) INPUTS(1) else INPUTS(0)) else SELF
    val inBillCopt = otherIn.R6[GroupElement]
    val inBillC    = inBillCopt.getOrElse(groupGenerator)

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
      meta.size == 6 &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      outR4 == keys &&
      outR7 == v15BillHash &&
      outR8.size == 32 &&
      outMeta.size == 6 &&
      outMeta(0) == minFloor &&
      outMeta(1) == sweepBuffer &&
      outMeta(2) == maxBills &&
      outLiabOpt.isDefined &&
      selfOut.value >= minFloor

    if (action == 0.toByte) {
      // Action 0: Homomorphic Blinded Underwriting with Bill-Auth Token + Native 24-Bit L1 Range Proof (T1-03!)
      val rangeBitsOpt = getVar[Coll[GroupElement]](3)
      val rangeBits    = rangeBitsOpt.getOrElse(Coll[GroupElement]())
      val bitsOk       = rangeBitsOpt.isDefined && rangeBits.size == 24
      val rangeReconOk = if (bitsOk) {
        val recon = reconstruct24(rangeBits)
        recon == out1C
      } else false

      val out1AuthOk =
        out1.tokens.size == 1 &&
        out1.tokens(0)._1 == billAuthId &&
        out1.tokens(0)._2 == 1L

      val termsOpt = out1.R8[Coll[Byte]]
      val terms = termsOpt.getOrElse(Coll[Byte]())
      val mat = if (terms.size == 32) byteArrayToLong(terms.slice(0, 8)) else 0L

      val underwriteOk =
        selfPreserved &&
        var1Opt.isDefined &&
        hasOut1 &&
        out1Copt.isDefined &&
        bitsOk &&
        rangeReconOk &&
        out1AuthOk &&
        termsOpt.isDefined && terms.size == 32 && mat > HEIGHT.toLong && mat <= 2147481487L &&
        selfOut.tokens(1)._2 == authSupplyIn - 1L &&
        activeBills < maxBills &&
        blake2b256(out1.propositionBytes) == v15BillHash &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills + 1L &&
        outMeta(4) == totalSettled &&
        outMeta(5) == lastSweepHeight &&
        outLiab == cLiab.multiply(out1C).multiply(var1Pt)

      if (underwriteOk) {
        val bitRangeZk = rangeBits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
          acc && (proveDlog(ci) || proveDlog(ci.multiply(negHu)))
        })
        bitRangeZk && proveDlog(var1Pt) && proveDlog(bankHotPk)
      } else {
        sigmaProp(false)
      }
    } else if (action == 1.toByte) {
      // Action 1: Public ZK Aggregate Solvency Attestation + Scorex AVL+ Book Anchor (0 ERG outflow)
      val safeLiab = if (var2Long >= 0L) var2Long else 0L
      val solvencyOk =
        selfPreserved &&
        selfOut.tokens == SELF.tokens &&
        var1Opt.isDefined &&
        var2Opt.isDefined &&
        var2Long >= 0L &&
        SELF.value >= var2Long + minFloor &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills &&
        outMeta(4) == totalSettled &&
        outMeta(5) == lastSweepHeight &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(solvencyOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 3.toByte) {
      // Action 3: Authenticated Blinded Settlement & Capital Recycling (T1-03!)
      val inBillAuthOk =
        otherIn.tokens.size == 1 &&
        otherIn.tokens(0)._1 == billAuthId &&
        otherIn.tokens(0)._2 == 1L

      val settleOk =
        selfPreserved &&
        var1Opt.isDefined &&
        hasIn2 &&
        hasOut1 &&
        inBillCopt.isDefined &&
        inBillAuthOk &&
        selfOut.tokens(1)._2 == authSupplyIn + 1L &&
        activeBills > 0L &&
        blake2b256(otherIn.propositionBytes) == v15BillHash &&
        blake2b256(OUTPUTS(0).propositionBytes) != v15BillHash &&
        selfOut.value >= SELF.value &&
        outMeta(3) == activeBills - 1L &&
        outMeta(4) == totalSettled + 1L &&
        outMeta(5) == lastSweepHeight &&
        cLiab == outLiab.multiply(inBillC).multiply(var1Pt)

      sigmaProp(settleOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 4.toByte) {
      // Action 4: Hardened L1-Enforced Surplus Sweep (T1-04: <=1.96% miner fee ratio + 30-block cooldown!)
      val safeLiab  = if (var2Long >= 0L) var2Long else 0L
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
        outMeta(3) == activeBills &&
        outMeta(4) == totalSettled &&
        outMeta(5) == HEIGHT.toLong &&
        outLiab == cLiab &&
        cLiab == pedersenH.exp(safeLiab.toBigInt).multiply(var1Pt)

      sigmaProp(sweepOk) && proveDlog(var1Pt) && proveDlog(bankHotPk)
    } else if (action == 6.toByte) {
      // Action 6: Hardened Co-Signed V15 Bill Split (T1-03 & T1-06 v0.9.4!):
      //   - Dispenses +1 billAuthId into split children OUTPUTS(1) & OUTPUTS(2) while keeping activeBills & C_liab synced
      //   - Enforces OUTPUTS.size <= 4, global billAuthId conservation, AND 48x native L1 24-bit COR range proofs (`var #4`)!
      val hasSplitIo = INPUTS.size >= 2 && INPUTS(0).id == SELF.id && OUTPUTS.size >= 3 && OUTPUTS.size <= 4
      val inBill     = if (hasSplitIo) INPUTS(1) else SELF
      val child0     = if (hasSplitIo) OUTPUTS(1) else selfOut
      val child1     = if (hasSplitIo) OUTPUTS(2) else selfOut
      val totalAuthOut = OUTPUTS.flatMap({ (o: Box) => o.tokens }).fold(0L, { (acc: Long, t: (Coll[Byte], Long)) =>
        if (t._1 == billAuthId) acc + t._2 else acc
      })
      val splitAuthOk =
        hasSplitIo &&
        blake2b256(inBill.propositionBytes) == v15BillHash &&
        inBill.tokens.size == 1 &&
        inBill.tokens(0)._1 == billAuthId &&
        inBill.tokens(0)._2 == 1L &&
        blake2b256(child0.propositionBytes) == v15BillHash &&
        blake2b256(child1.propositionBytes) == v15BillHash &&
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
        outMeta(3) == activeBills + 1L &&
        outMeta(4) == totalSettled &&
        outMeta(5) == lastSweepHeight

      if (coSplitOk) {
        val bitRangeZk = rangeBits.fold(sigmaProp(true), { (acc: SigmaProp, ci: GroupElement) =>
          acc && (proveDlog(ci) || proveDlog(ci.multiply(negHu)))
        })
        bitRangeZk && proveDlog(var1Pt) && proveDlog(bankHotPk)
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
        blake2b256(bill.propositionBytes) == v15BillHash &&
        bill.tokens.size == 1 && bill.tokens(0)._1 == billAuthId && bill.tokens(0)._2 == 1L &&
        selfOut.tokens(1)._2 == authSupplyIn + 1L &&
        maturity > 0L && maturity <= HEIGHT.toLong - 2160L &&
        var1Opt.isDefined && var2Long > 0L &&
        commitment == pedersenH.exp(var2Long.toBigInt).multiply(var1Pt) &&
        cLiab == outLiab.multiply(commitment) &&
        activeBills > 0L && outMeta(3) == activeBills - 1L && outMeta(4) == totalSettled + 1L &&
        outMeta(5) == lastSweepHeight && outR8 == SELF.R8[Coll[Byte]].get &&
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
