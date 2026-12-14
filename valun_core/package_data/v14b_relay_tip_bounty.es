{
  // Valun V14B: Permissionless Self-Subsidizing Bitcoin PoW Relay Tip-Bounty Covenant (Ergo 6.0.8)
  //
  // Composes atomically with `v14_bitcoin_header_relay.es` (`INPUTS(0)` -> `OUTPUTS(0)`):
  //   - ZERO signatures (`0 B` spending proof!) on Action 0 (Claim) and Action 1 (Top-Up).
  //   - Enables `$0.000 ERG` gasless external relayers to earn deterministic ERG micro-bounties
  //     for advancing real Bitcoin Mainnet PoW headers on Ergo L1.
  //
  // Registers:
  //   R4: Coll[Byte] (98B) = relayNftId(32B) || ownerColdPk(33B) || ownerTreasuryPk(33B)
  //   R5: Coll[Long] (6)   = Coll(bountyPerHeader, maxBountyPerTx, minReserveFloor,
  //                               maxTargetHeight, highWaterTipHeight, totalHeadersPaid)
  //
  // Context var(0) SByte action:
  //   0 = Permissionless Relay Tip-Bounty Claim (0 B proof; composes with INPUTS(0) BitcoinHeaderRelay)
  //   1 = Permissionless Bounty Reserve Top-Up  (0 B proof; adds >= 0.001 ERG)
  //   2 = Sovereign Owner Cold-Key Governance   (proveDlog(ownerColdPk))
  //   3 = Post-Target Surplus Sweep to Immutable Owner Treasury (0 B proof once highWater >= maxTarget)

  val action = getVar[Byte](0).getOrElse(0.toByte)
  val r4     = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
  val r5     = SELF.R5[Coll[Long]].getOrElse(Coll[Long]())

  val shapeOk = r4.size == 98 && r5.size == 6

  val relayNftId      = if (shapeOk) r4.slice(0, 32)  else Coll[Byte]()
  val ownerColdPk     = if (shapeOk) r4.slice(32, 65) else Coll[Byte]()
  val ownerTreasuryPk = if (shapeOk) r4.slice(65, 98) else Coll[Byte]()

  val bountyPerHeader    = if (shapeOk) r5(0) else 0L
  val maxBountyPerTx     = if (shapeOk) r5(1) else 0L
  val minReserveFloor    = if (shapeOk) r5(2) else 1000000L
  val maxTargetHeight    = if (shapeOk) r5(3) else 0L
  val highWaterTipHeight = if (shapeOk) r5(4) else 0L
  val totalHeadersPaid   = if (shapeOk) r5(5) else 0L

  val paramsOk =
    shapeOk &&
    bountyPerHeader > 0L &&
    maxBountyPerTx >= bountyPerHeader &&
    minReserveFloor >= 1000000L &&
    maxTargetHeight > 0L &&
    highWaterTipHeight >= 0L &&
    totalHeadersPaid >= 0L

  // Action 0: Permissionless Self-Subsidizing Tip-Bounty Claim (0 B spending proof!)
  val isClaimOk = if (action == 0.toByte && paramsOk && INPUTS.size >= 2 && OUTPUTS.size >= 2 && INPUTS(1).id == SELF.id) {
    val relayIn  = INPUTS(0)
    val relayOut = OUTPUTS(0)
    val selfOut  = OUTPUTS(1)

    val relayIdentityOk =
      relayIn.tokens.size == 1 &&
      relayIn.tokens(0)._1 == relayNftId &&
      relayIn.tokens(0)._2 == 1L &&
      relayOut.tokens == relayIn.tokens &&
      relayOut.propositionBytes == relayIn.propositionBytes &&
      relayOut.value >= relayIn.value

    val oldMeta = relayIn.R5[Coll[Long]].getOrElse(Coll[Long]())
    val newMeta = relayOut.R5[Coll[Long]].getOrElse(Coll[Long]())
    val oldWork = relayIn.R7[BigInt].getOrElse(0.toBigInt)
    val newWork = relayOut.R7[BigInt].getOrElse(0.toBigInt)

    val relayAdvanceOk = if (relayIdentityOk && oldMeta.size == 3 && newMeta.size == 3) {
      val oldTipH = oldMeta(0)
      val newTipH = newMeta(0)
      val cappedNewTip = if (newTipH > maxTargetHeight) maxTargetHeight else newTipH
      val paidHeaders  = cappedNewTip - highWaterTipHeight

      // Hard economic invariants:
      //  1) Strictly increasing Bitcoin PoW chainwork (`newWork > oldWork`) verified by INPUTS(0) relay script
      //  2) Anti-stale-branch & anti-reorg-farming: `oldTipH >= highWaterTipHeight` and `newTipH > highWaterTipHeight`
      //  3) Bounded batch: `1 <= paidHeaders <= 6` (each BTC height paid AT MOST ONCE!)
      //  4) Hard per-header cap (`paidHeaders * bountyPerHeader`) & per-TX cap (`maxBountyPerTx`)
      //  5) Hard reserve floor (`selfOut.value >= minReserveFloor`) & exact monotonic watermark update
      val progressOk =
        newWork > oldWork &&
        oldTipH >= highWaterTipHeight &&
        newTipH > highWaterTipHeight &&
        paidHeaders >= 1L &&
        paidHeaders <= 6L

      if (progressOk) {
        val rawBounty     = paidHeaders * bountyPerHeader
        val allowedPayout = if (rawBounty > maxBountyPerTx) maxBountyPerTx else rawBounty
        val expectedR5    = Coll(
          bountyPerHeader,
          maxBountyPerTx,
          minReserveFloor,
          maxTargetHeight,
          cappedNewTip,
          totalHeadersPaid + paidHeaders
        )
        selfOut.propositionBytes == SELF.propositionBytes &&
        selfOut.tokens == SELF.tokens &&
        selfOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == r4 &&
        selfOut.R5[Coll[Long]].getOrElse(Coll[Long]()) == expectedR5 &&
        selfOut.value >= minReserveFloor &&
        selfOut.value >= SELF.value - allowedPayout
      } else {
        false
      }
    } else {
      false
    }
    relayAdvanceOk
  } else {
    false
  }

  // Action 1: Permissionless Reserve Top-Up (0 B proof; strictly increases ERG >= +0.001 ERG)
  val isTopUpOk = if (action == 1.toByte && paramsOk && INPUTS(0).id == SELF.id && OUTPUTS.size >= 1) {
    val out0 = OUTPUTS(0)
    out0.propositionBytes == SELF.propositionBytes &&
    out0.tokens == SELF.tokens &&
    out0.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == r4 &&
    out0.R5[Coll[Long]].getOrElse(Coll[Long]()) == r5 &&
    out0.value >= SELF.value + 1000000L
  } else {
    false
  }

  // Action 2: Sovereign Cold-Key Governance / Reclaim
  val isColdReclaim = if (action == 2.toByte && shapeOk) {
    proveDlog(decodePoint(ownerColdPk))
  } else {
    sigmaProp(false)
  }

  // Action 3: Permissionless Post-Target Surplus Sweep STRICTLY to Immutable Owner Treasury (0 B proof!)
  val isTreasurySweepOk = if (
    action == 3.toByte &&
    paramsOk &&
    highWaterTipHeight >= maxTargetHeight &&
    INPUTS(0).id == SELF.id &&
    OUTPUTS.size == 3
  ) {
    val out0 = OUTPUTS(0)
    val out1 = OUTPUTS(1)
    val out2 = OUTPUTS(2)
    val expectedTreasuryProp = fromBase16("0008cd") ++ ownerTreasuryPk
    val swept = SELF.value - out0.value - out2.value
    out0.propositionBytes == SELF.propositionBytes &&
    out0.tokens == SELF.tokens &&
    out0.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == r4 &&
    out0.R5[Coll[Long]].getOrElse(Coll[Long]()) == r5 &&
    out0.value >= minReserveFloor &&
    out1.propositionBytes == expectedTreasuryProp &&
    out1.value >= swept &&
    out1.value >= 1000000L &&
    out2.value <= 5000000L
  } else {
    false
  }

  sigmaProp(isClaimOk || isTopUpOk || isTreasurySweepOk) || isColdReclaim
}
