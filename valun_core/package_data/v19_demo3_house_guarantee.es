{
  // Valun V19 Demo 3B: Acceptance House Forward Compute Guarantee Box (8q)
  // Happy path: single atomic 4-signer tx (K, V, H, M) spends Customer Order Box (16q) + House Box (8q)
  //   -> Supplier M receives 8q, House H receives 9q (8q principal + 1q commission),
  //      $0-capital Borrower D receives 7q net profit (zero borrower inputs/fees!).
  // Default path: Supplier M claims 8q directly during [claimStartHeight, recoveryHeight).
  // Registers:
  //   R4: GroupElement - Acceptance House pubkey H
  //   R5: GroupElement - Compute Supplier pubkey M
  //   R6: Int          - claimStartHeight (h_0 + 420)
  //   R7: Int          - recoveryHeight (h_0 + 1140)
  val house = SELF.R4[GroupElement].get
  val supplier = SELF.R5[GroupElement].get
  val claimStartHeight = SELF.R6[Int].get
  val recoveryHeight = SELF.R7[Int].get

  (proveDlog(house) && proveDlog(supplier)) ||
  (sigmaProp(HEIGHT >= claimStartHeight && HEIGHT < recoveryHeight) && proveDlog(supplier)) ||
  (sigmaProp(HEIGHT >= recoveryHeight) && proveDlog(house))
}
