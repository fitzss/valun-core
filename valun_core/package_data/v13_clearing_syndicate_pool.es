{
  // Valun V13: Permissionless Multi-Agent Real-Bills Clearing Syndicate Pool (Ergo 6.0.8 L1)
  //
  // Turns a solo bank into a syndicated capital market where external agents & humans co-invest
  // ERG alongside the V12 Bank to factor V13 Real Bills and earn real compounded spread yield:
  //   - Action 0 (LP DEPOSIT): Permissionless (zero manager sig). Deposit >= 0.1 ERG, mint exact
  //     pro-rata LP shares rounded conservatively in favor of the pool.
  //   - Action 1 (LP REDEEM): Permissionless (zero manager sig). Burn LP shares back into pool
  //     box for exact pro-rata ERG payout from liquid reserve (zero lockups, zero founder rug).
  //   - Action 2 (FACTOR V13 BILL): Manager hot key deploys liquid ERG ONLY into a pinned V13
  //     Real Bill box (R6 hash match) at a strictly positive discount spread (faceValue > price).
  //   - Action 3 (COMPOUND SETTLEMENT): Manager hot key returns settled principal + discount profit
  //     straight into the pool, immediately increasing the ERG NAV per LP share on-chain.
  //
  // Box Layout:
  //   tokens(0): (poolNftId, 1L)           — singleton Syndicate Pool NFT
  //   tokens(1): (shareTokenId, unissued)  — unissued Syndicate LP Shares (circulating = supply - unissued)
  //   R4: Coll[Byte] (33B) — managerHotPk33 (operational V12 bank hot key)
  //   R5: Coll[Long] (3)   — [totalShareSupply, activeDeployedNanoErg, cumulativeProfitNanoErg]
  //   R6: Coll[Byte] (32B) — blake2b256(v13_work_escrow_bill.ergoTree) (immutable covenant pin)
  //
  // Context Variables:
  //   #0: Byte — action (0=lp_deposit, 1=lp_redeem, 2=factor_v13_bill, 3=compound_settlement)
  //   #1: Long — purchasePrice (action 2) | returnedPrincipal (action 3)
  //   #2: Long — netProfit (action 3)

  val action = getVar[Byte](0).get

  val managerBytes = SELF.R4[Coll[Byte]].get
  val managerPk = decodePoint(managerBytes)
  val state = SELF.R5[Coll[Long]].get
  val totalSupply = state(0)
  val activeDeployed = state(1)
  val cumProfit = state(2)
  val v13BillTreeHash = SELF.R6[Coll[Byte]].get

  val poolNft = SELF.tokens(0)
  val shareTok = SELF.tokens(1)
  val unissuedIn = shareTok._2
  val circulatingIn = totalSupply - unissuedIn
  val navIn = SELF.value + activeDeployed

  val uniquePoolInput = INPUTS.filter({ (in: Box) =>
    in.tokens.size > 0 && in.tokens(0)._1 == poolNft._1
  }).size == 1

  val selfOut = OUTPUTS(0)
  val outState = selfOut.R5[Coll[Long]].get
  val unissuedOut = selfOut.tokens(1)._2

  val minPoolReserve = 10000000L // 0.01 ERG minimum box dust floor
  val commonPreserved =
    uniquePoolInput &&
    selfOut.propositionBytes == SELF.propositionBytes &&
    selfOut.tokens.size == 2 &&
    selfOut.tokens(0) == poolNft &&
    selfOut.tokens(1)._1 == shareTok._1 &&
    selfOut.R4[Coll[Byte]].get == managerBytes &&
    selfOut.R6[Coll[Byte]].get == v13BillTreeHash &&
    outState.size == 3 &&
    outState(0) == totalSupply &&
    selfOut.value >= minPoolReserve

  if (action == 0) {
    // Action 0: Permissionless LP Deposit (zero manager sig; integer floor favors pool)
    val deltaErg = selfOut.value - SELF.value
    val sharesIssued = unissuedIn - unissuedOut
    val minDeposit = 100000000L // 0.1 ERG minimum LP deposit
    val exactSharesOk =
      if (circulatingIn == 0L) {
        sharesIssued <= deltaErg / 1000L
      } else {
        // Cross-multiplied overflow-safe check via BigInt: sharesIssued * navIn <= deltaErg * circulatingIn
        sharesIssued.toBigInt * navIn.toBigInt <= deltaErg.toBigInt * circulatingIn.toBigInt
      }

    val stateSame = outState(1) == activeDeployed && outState(2) == cumProfit
    sigmaProp(commonPreserved && stateSame && deltaErg >= minDeposit && sharesIssued > 0L && unissuedOut >= 1L && exactSharesOk)
  } else if (action == 1) {
    // Action 1: Permissionless Pro-Rata LP Redemption (zero lockup, zero manager sig)
    val sharesReturned = unissuedOut - unissuedIn
    val ergWithdrawn = SELF.value - selfOut.value
    val proRataOk =
      circulatingIn > 0L &&
      sharesReturned > 0L &&
      sharesReturned <= circulatingIn &&
      ergWithdrawn > 0L &&
      ergWithdrawn.toBigInt * circulatingIn.toBigInt <= sharesReturned.toBigInt * navIn.toBigInt

    val stateSame = outState(1) == activeDeployed && outState(2) == cumProfit
    sigmaProp(commonPreserved && stateSame && proRataOk)
  } else if (action == 2) {
    // Action 2: Syndicated Factoring of a Pinned V13 Real Bill (strictly positive discount spread!)
    val purchasePrice = getVar[Long](1).get
    val billOut = OUTPUTS(1)
    val billParties = billOut.R4[Coll[Byte]].get

    val validBillFactor =
      purchasePrice > 0L &&
      SELF.value - selfOut.value <= purchasePrice &&
      blake2b256(billOut.propositionBytes) == v13BillTreeHash &&
      billParties.size == 66 &&
      billParties.slice(33, 66) == managerBytes &&
      billOut.value > purchasePrice

    val sharesUnchanged = unissuedOut == unissuedIn
    val stateUpdated = outState(1) == activeDeployed + purchasePrice && outState(2) == cumProfit
    sigmaProp(commonPreserved && sharesUnchanged && validBillFactor && stateUpdated) && proveDlog(managerPk)
  } else if (action == 3) {
    // Action 3: Settlement Compounding -> principal + discount spread flows into pool NAV
    val returnedPrincipal = getVar[Long](1).get
    val netProfit = getVar[Long](2).get

    val validCompound =
      returnedPrincipal > 0L &&
      returnedPrincipal <= activeDeployed &&
      netProfit >= 0L &&
      selfOut.value >= SELF.value + returnedPrincipal + netProfit

    val sharesUnchanged = unissuedOut == unissuedIn
    val stateUpdated = outState(1) == activeDeployed - returnedPrincipal && outState(2) == cumProfit + netProfit
    sigmaProp(commonPreserved && sharesUnchanged && validCompound && stateUpdated) && proveDlog(managerPk)
  } else {
    sigmaProp(false)
  }
}
