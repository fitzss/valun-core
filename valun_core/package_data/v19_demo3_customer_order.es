{
  // Valun V19 Demo 3A: Witness-Gated Customer Order Box (16q) for $0-Capital Agent Settlement
  // Registers:
  //   R4: GroupElement - customer pubkey K
  //   R5: GroupElement - deterministic GitBills witness pubkey V
  //   R6: Int          - expiryHeight (h_0 + 400)
  //   R7: Coll[Byte]   - 32-byte facility/order commitment
  val customer = SELF.R4[GroupElement].get
  val witness = SELF.R5[GroupElement].get
  val expiryHeight = SELF.R6[Int].get

  (sigmaProp(HEIGHT < expiryHeight) && proveDlog(customer) && proveDlog(witness)) ||
  (sigmaProp(HEIGHT >= expiryHeight) && proveDlog(customer))
}
