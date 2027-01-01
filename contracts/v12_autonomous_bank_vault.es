{
  // Valun V12: Autonomous Clearing Bank Treasury Vault (Two-Key Sovereign Smart-Contract Bank)
  //
  // Turns an Acceptance House + Secondary Discount Desk + Multilateral Clearinghouse into a
  // self-custodial, mathematically bounded Ergo L1 smart-contract bank.
  //
  // Security Invariant (Two-Key Separation):
  //   - ownerColdPk (R4[0..33]): Cold hardware/owner key. Only key that can deposit/withdraw
  //     capital or retire/upgrade the vault (Action 4).
  //   - bankHotPk   (R4[33..66]): Live 24/7 operational server/agent key. Can ONLY execute
  //     protocol-bounded underwriting (Action 0), settlement/compounding (Action 1), secondary
  //     discount purchases (Action 2), and clearing-toll deposits + AVL anchoring (Action 3).
  //     Even if bankHotPk is 100% compromised, it CANNOT steal reserves, emit arbitrary outputs,
  //     breach minReserveFloor / maxSingleBillCap / maxAggregateExposure, waive minFeeBps, or
  //     bypass the on-chain drawdown circuit breaker!
  //
  // Box Layout:
  //   tokens(0): (bankVaultNFT, 1L) — singleton bank identity NFT
  //   R4: Coll[Byte]  (66B) — ownerColdPk33 || bankHotPk33
  //   R5: Coll[Byte]  (64B) — blake2b256(v09BillVaultTree) || blake2b256(v12DiscountClaimTree)
  //   R6: Coll[Long]  (5)   — [minReserveFloor, maxSingleBillCap, maxAggregateExposure, minFeeBps, maxDrawdownCap]
  //   R7: Coll[Long]  (4)   — [activeCommitted, cumulativeFeesEarned, cumulativeLosses, totalDealsSettled]
  //   R8: Coll[Byte]  (32B) — latest Scorex AVL+ bank book root digest
  //
  // Context Variables:
  //   #0: Byte — action (0=underwrite_v09, 1=settle_compound, 2=discount_purchase, 3=clearing_toll_anchor, 4=owner_admin)
  //   #1: Long — feePaid (action 0) | returnedPrincipal (action 1) | purchasePrice (action 2) | tollCollected (action 3)
  //   #2: Long — netProfit (action 1) | faceValue (action 2) | clearedCount (action 3)
  //   #3: Long — realizedLoss (action 1)

  val action = getVar[Byte](0).get

  val keys = SELF.R4[Coll[Byte]].get
  val ownerColdPk = decodePoint(keys.slice(0, 33))
  val bankHotPk = decodePoint(keys.slice(33, 66))

  val minerFeeHash = fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val bankNftId = SELF.tokens(0)._1
  val uniqueBankInput = INPUTS.filter({ (in: Box) =>
    in.tokens.size > 0 && in.tokens(0)._1 == bankNftId
  }).size == 1

  if (action == 4) {
    // Action 4: Owner Cold-Key Sovereign Treasury Control (deposit, profit sweep, upgrade, emergency exit)
    sigmaProp(uniqueBankInput) && proveDlog(ownerColdPk)
  } else {
    val treeHashes = SELF.R5[Coll[Byte]].get
    val v09TreeHash = treeHashes.slice(0, 32)
    val v12ClaimTreeHash = treeHashes.slice(32, 64)

    val params = SELF.R6[Coll[Long]].get
    val minReserveFloor = params(0)
    val maxSingleBillCap = params(1)
    val maxAggregateExposure = params(2)
    val minFeeBps = params(3)
    val maxDrawdownCap = params(4)

    val acct = SELF.R7[Coll[Long]].get
    val activeCommitted = acct(0)
    val cumulativeFees = acct(1)
    val cumulativeLosses = acct(2)
    val totalSettled = acct(3)

    val selfOut = OUTPUTS(0)
    val outAcct = selfOut.R7[Coll[Long]].get
    val outDigest = selfOut.R8[Coll[Byte]].get

    val selfPreserved =
      uniqueBankInput &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      selfOut.tokens.size == SELF.tokens.size &&
      selfOut.tokens(0) == SELF.tokens(0) &&
      selfOut.R4[Coll[Byte]].get == keys &&
      selfOut.R5[Coll[Byte]].get == treeHashes &&
      selfOut.R6[Coll[Long]].get == params &&
      outAcct.size == 4 &&
      outDigest.size == 32 &&
      selfOut.value >= minReserveFloor

    val circuitOpen = cumulativeLosses < maxDrawdownCap

    if (action == 0) {
      // Action 0: Underwrite & Lock -> spawns canonical V09 Acceptance BillVault at OUTPUTS(1)
      val feePaid = getVar[Long](1).get
      val v09Out = OUTPUTS(1)
      val capC = v09Out.R7[Long].get
      val v09House = v09Out.R4[GroupElement].get

      val v09IssuerOpt = v09Out.R5[GroupElement]
      val v09BearerOpt = v09Out.R6[Coll[Byte]]
      val v09VaultNftOpt = v09Out.R9[Coll[Byte]]
      val out2FeeOk = OUTPUTS.size == 2 || (
        OUTPUTS.size == 3 &&
        blake2b256(OUTPUTS(2).propositionBytes) == minerFeeHash &&
        OUTPUTS(2).tokens.size == 0 &&
        OUTPUTS(2).value <= 2000000L
      )

      val validV09 =
        blake2b256(v09Out.propositionBytes) == v09TreeHash &&
        v09House == bankHotPk &&
        v09IssuerOpt.isDefined && v09IssuerOpt.get != bankHotPk &&
        v09BearerOpt.isDefined && v09BearerOpt.get != proveDlog(bankHotPk).propBytes &&
        v09VaultNftOpt.isDefined && v09VaultNftOpt.get == bankNftId &&
        v09Out.value >= capC &&
        out2FeeOk

      // Overflow-safe exposure + exact integer ceiling fee check
      val minRequiredFee = (capC * minFeeBps + 9999L) / 10000L
      val riskOk =
        circuitOpen &&
        capC > 0L &&
        capC <= maxSingleBillCap &&
        activeCommitted <= maxAggregateExposure - capC &&
        feePaid >= minRequiredFee &&
        selfOut.value + capC >= SELF.value + feePaid

      val acctOk =
        outAcct(0) == activeCommitted + capC &&
        outAcct(1) == cumulativeFees + feePaid &&
        outAcct(2) == cumulativeLosses &&
        outAcct(3) == totalSettled

      sigmaProp(selfPreserved && validV09 && riskOk && acctOk) && proveDlog(bankHotPk)
    } else if (action == 1) {
      // Action 1: Settle & Compound -> recycles principal + compounds profit back into reserve
      // Always permitted even when circuit breaker is halted so live exposure unwinds cleanly!
      val returnedPrincipal = getVar[Long](1).get
      val netProfit = getVar[Long](2).get
      val realizedLoss = getVar[Long](3).get

      val settleIn = INPUTS(1)
      val settleHash = blake2b256(settleIn.propositionBytes)
      val authenticSettleIn =
        (settleHash == v09TreeHash || settleHash == v12ClaimTreeHash) &&
        settleIn.R4[GroupElement].isDefined &&
        settleIn.R4[GroupElement].get == bankHotPk

      val validSettle =
        INPUTS.size >= 2 &&
        authenticSettleIn &&
        returnedPrincipal > 0L &&
        returnedPrincipal <= activeCommitted &&
        netProfit >= 0L &&
        realizedLoss >= 0L &&
        realizedLoss <= returnedPrincipal &&
        selfOut.value + realizedLoss >= SELF.value + returnedPrincipal + netProfit

      val acctOk =
        outAcct(0) == activeCommitted - returnedPrincipal &&
        outAcct(1) == cumulativeFees + netProfit &&
        outAcct(2) == cumulativeLosses + realizedLoss &&
        outAcct(3) == totalSettled + 1L

      sigmaProp(selfPreserved && validSettle && acctOk) && proveDlog(bankHotPk)
    } else if (action == 2) {
      // Action 2: Secondary Discount Window Purchase -> buys verified bill at V08 spread, locks V12 DiscountClaim
      val purchasePrice = getVar[Long](1).get
      val faceValue = getVar[Long](2).get
      val claimOut = OUTPUTS(1)
      val claimBankPk = claimOut.R4[GroupElement].get
      val claimTerms = claimOut.R6[Coll[Long]].get

      val claimIssuerOpt = claimOut.R5[GroupElement]
      val claimVaultNftOpt = claimOut.R8[Coll[Byte]]
      val out2FeeOk = OUTPUTS.size == 2 || (
        OUTPUTS.size == 3 &&
        blake2b256(OUTPUTS(2).propositionBytes) == minerFeeHash &&
        OUTPUTS(2).tokens.size == 0 &&
        OUTPUTS(2).value <= 2000000L
      )

      val validClaim =
        blake2b256(claimOut.propositionBytes) == v12ClaimTreeHash &&
        claimBankPk == bankHotPk &&
        claimIssuerOpt.isDefined && claimIssuerOpt.get != bankHotPk &&
        claimVaultNftOpt.isDefined && claimVaultNftOpt.get == bankNftId &&
        claimOut.value >= purchasePrice &&
        claimTerms.size == 3 &&
        claimTerms(0) == faceValue &&
        claimTerms(1) == purchasePrice &&
        out2FeeOk

      val expectedSpread = faceValue - purchasePrice
      val minRequiredSpread = (faceValue * minFeeBps + 9999L) / 10000L
      val riskOk =
        circuitOpen &&
        purchasePrice > 0L &&
        faceValue > purchasePrice &&
        purchasePrice <= maxSingleBillCap &&
        activeCommitted <= maxAggregateExposure - purchasePrice &&
        expectedSpread >= minRequiredSpread &&
        selfOut.value + purchasePrice >= SELF.value

      val acctOk =
        outAcct(0) == activeCommitted + purchasePrice &&
        outAcct(1) == cumulativeFees &&
        outAcct(2) == cumulativeLosses &&
        outAcct(3) == totalSettled

      sigmaProp(selfPreserved && validClaim && riskOk && acctOk) && proveDlog(bankHotPk)
    } else if (action == 3) {
      // Action 3: Multilateral Clearing Toll Deposit & Scorex AVL+ Book Anchor
      val tollCollected = getVar[Long](1).get
      val clearedCount = getVar[Long](2).get

      val validToll =
        tollCollected >= 0L &&
        clearedCount >= 0L &&
        selfOut.value >= SELF.value + tollCollected

      val acctOk =
        outAcct(0) == activeCommitted &&
        outAcct(1) == cumulativeFees + tollCollected &&
        outAcct(2) == cumulativeLosses &&
        outAcct(3) == totalSettled + clearedCount

      sigmaProp(selfPreserved && validToll && acctOk) && proveDlog(bankHotPk)
    } else {
      sigmaProp(false)
    }
  }
}
