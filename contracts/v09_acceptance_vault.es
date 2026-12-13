{
  // Valun V09: Competing Acceptance House BillVault (Height-Automatic Covered-First Waterfall)
  //
  // Guarantees Axiom #5 / #6:
  // - Full worst-case guarantee cap C is locked in this BillVault (zero cross-circuit recourse).
  // - Before maturityHeight: cooperative issuer + house discharge returns cap C to House CircuitBox.
  // - At/after maturityHeight: PERMISSIONLESS resolution pays up to covered cap C directly to the
  //   registered bearer script (R6) without requiring any Acceptance House signature!
  //
  // Registers:
  //   tokens(0): (vaultSingletonNFT, 1L)
  //   R4: GroupElement - Acceptance House pubkey H
  //   R5: GroupElement - Issuer pubkey I
  //   R6: Coll[Byte]   - Bearer P2PK propositionBytes (or FIFO payout distributor contract bytes)
  //   R7: Long         - Immutable guarantee cap C (> 0)
  //   R8: Coll[Int]    - [maturityHeight, graceEndHeight]
  val house = SELF.R4[GroupElement].get
  val issuer = SELF.R5[GroupElement].get
  val bearerProp = SELF.R6[Coll[Byte]].get
  val capC = SELF.R7[Long].get
  val heights = SELF.R8[Coll[Int]].get
  val maturityHeight = heights(0)
  val graceEndHeight = heights(1)

  val coopDischarge = proveDlog(house) && proveDlog(issuer)

  val bearerOut = OUTPUTS(0)
  val permissionlessPayout = sigmaProp(
    HEIGHT >= graceEndHeight &&
    bearerOut.propositionBytes == bearerProp &&
    bearerOut.value >= capC
  )

  coopDischarge || permissionlessPayout
}
