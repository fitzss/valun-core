{
  // Valun V12 Discount Claim Box (Secondary Discount Window Instrument)
  //
  // Created atomically by `v12_autonomous_bank_vault.es` Action 2 when the Autonomous Bank
  // purchases a verified bill at an integer V08-RISK-1 discount (P < F) to provide instant
  // liquidity to an agent/holder and capture the discount-to-par spread (F - P) at maturity.
  //
  // Registers:
  //   R4: GroupElement - Bank hot operational pubkey B (claim owner / settlement recycler)
  //   R5: GroupElement - Issuer/obligor pubkey I
  //   R6: Coll[Long]   - [faceF, purchasePriceP, maturityHeight]
  //   R7: Coll[Byte]   - billId32 (32-byte canonical bill identifier)
  //
  // Spending paths:
  //   1. Bank settlement / recycling into V12 Vault Action 1: proveDlog(B)
  //   2. Permissionless issuer maturity repayment: issuer pays >= faceF directly to Bank P2PK
  //      (or V12 Bank Vault) at or before maturityHeight without requiring Bank interaction.
  val bankPk = SELF.R4[GroupElement].get
  val terms = SELF.R6[Coll[Long]].get
  val faceF = terms(0)
  val maturityHeight = terms(2)

  val vaultNft = SELF.R8[Coll[Byte]].get
  val vaultReturn = (
    INPUTS.size >= 2 &&
    INPUTS(0).id != SELF.id &&
    INPUTS(0).tokens.size >= 1 &&
    INPUTS(0).tokens(0) == (vaultNft, 1L) &&
    OUTPUTS(0).propositionBytes == INPUTS(0).propositionBytes &&
    OUTPUTS(0).tokens.size >= 1 &&
    OUTPUTS(0).tokens(0) == (vaultNft, 1L) &&
    OUTPUTS(0).value >= INPUTS(0).value + SELF.value
  )
  val bankRecycle = sigmaProp(vaultReturn) && proveDlog(bankPk)

  val bankOut = OUTPUTS(0)
  val permissionlessRepay = sigmaProp(
    HEIGHT <= maturityHeight &&
    bankOut.propositionBytes == proveDlog(bankPk).propBytes &&
    bankOut.value >= faceF
  )

  bankRecycle || permissionlessRepay
}
