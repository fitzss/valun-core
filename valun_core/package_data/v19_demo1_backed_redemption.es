{
  // Valun V19 Demo 1: Backed Issuer Dedicated Redemption Box (Par 0 bp vs Wildcat 10,000 bp)
  // Registers:
  //   R4: Coll[Byte]   - 32-byte note/order commitment
  //   R5: GroupElement - merchant pubkey M
  //   R6: GroupElement - issuer pubkey I
  //   R7: Int          - expiryHeight (h_0 + 60)
  //   R8: Int          - recoveryHeight (h_0 + 780)
  val merchant = SELF.R5[GroupElement].get
  val issuer = SELF.R6[GroupElement].get
  val recoveryHeight = SELF.R8[Int].get

  (proveDlog(merchant) && sigmaProp(HEIGHT < recoveryHeight)) ||
  (proveDlog(issuer) && sigmaProp(HEIGHT >= recoveryHeight))
}
