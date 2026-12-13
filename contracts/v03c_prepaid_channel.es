{
  // Valun V03C: Bilateral Prepaid Compute/Payment Channel (Single Terminal Spend, No Tracker)
  //
  // Fixes two real hazards identified in Celaut #711 & ADR-001:
  // 1. 33-byte typed ChannelRef33 (0x04 || SELF.id) prevents EIP-4 boxId == tokenId aliasing.
  // 2. Voucher branch requires proveDlog(payee), preventing third-party stale-voucher griefing.
  //
  // Registers:
  //   R4: GroupElement - payer pubkey X
  //   R5: GroupElement - payee pubkey Y (X != Y)
  //   R6: Coll[Byte]   - 33-byte AssetRef33 (0x00 || 0x00*32 for native ERG)
  //   R7: Long         - channel capacity F (> 0)
  //   R8: Coll[Int]    - [openingHeight, expiryHeight]
  //
  // Context variables:
  //   #0: Byte       - action (0 = cooperative, 1 = payee voucher claim, 2 = payer post-expiry refund)
  //   #1: Long       - voucher cumulative amount (action == 1)
  //   #2: Coll[Byte] - payer 65-byte Strong Fiat-Shamir Schnorr signature A33 || z32 (action == 1)

  val action = getVar[Byte](0).get
  val payer = SELF.R4[GroupElement].get
  val payee = SELF.R5[GroupElement].get
  val assetRef = SELF.R6[Coll[Byte]].get
  val capacity = SELF.R7[Long].get
  val heights = SELF.R8[Coll[Int]].get
  val expiryHeight = heights(1)

  if (action == 0.toByte) {
    // Cooperative mutual settlement at any height
    proveDlog(payer) && proveDlog(payee)
  } else if (action == 1.toByte) {
    // Payee voucher claim before expiry (requires payee sig to block stale-voucher griefing)
    val amount = getVar[Long](1).get
    val sigBytes = getVar[Coll[Byte]](2).get

    val channelRef = Coll(4.toByte) ++ SELF.id
    val message = blake2b256(
      channelRef ++
      assetRef ++
      payer.getEncoded ++
      payee.getEncoded ++
      longToByteArray(amount) ++
      longToByteArray(expiryHeight.toLong)
    )

    val g: GroupElement = groupGenerator
    val aBytes = sigBytes.slice(0, 33)
    val zBytes = sigBytes.slice(33, 65)
    val aPoint = decodePoint(aBytes)
    val zInt = byteArrayToBigInt(zBytes)
    val eBytes = blake2b256(aBytes ++ message ++ payer.getEncoded)
    val eInt = byteArrayToBigInt(eBytes)
    val validVoucher = (sigBytes.size == 65) && (g.exp(zInt) == aPoint.multiply(payer.exp(eInt)))

    val validAmount = (amount > 0L) && (amount <= capacity) && (amount <= SELF.value)
    val payeeOut = OUTPUTS(0)
    val payeePaid = (payeeOut.propositionBytes == proveDlog(payee).propBytes) && (payeeOut.value >= amount)

    val remainder = SELF.value - amount
    val remainderReturned = if (remainder >= 1000000L) {
      val payerOut = OUTPUTS(1)
      (payerOut.propositionBytes == proveDlog(payer).propBytes) && (payerOut.value >= remainder)
    } else {
      true
    }

    sigmaProp(HEIGHT < expiryHeight && validAmount && validVoucher && payeePaid && remainderReturned) && proveDlog(payee)
  } else if (action == 2.toByte) {
    // Unilateral payer refund at or after expiryHeight
    sigmaProp(HEIGHT >= expiryHeight) && proveDlog(payer)
  } else {
    sigmaProp(false)
  }
}
