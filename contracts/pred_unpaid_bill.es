{
  // Predicate 3: Unpaid Commercial Bill Past Maturity (V18.2 Netting-Compressed Trade Credit Surety).
  // R4 = warrantId32 (claimant-scoped in Slot 3), R5 = vaultNft32,
  // R6 = v182Hash32 || billToken32 || creditorTag33 || grace8 (105B), R7 = payout.
  // Deducts bill.value collateral (`residual - bill.value >= payout`) blocking double-recovery.
  val wid = SELF.R4[Coll[Byte]].get
  val vnft = SELF.R5[Coll[Byte]].get
  val subj = SELF.R6[Coll[Byte]].get
  val payout = SELF.R7[Long].get
  val residual = getVar[Long](0).getOrElse(0L)
  val blindOpt = getVar[GroupElement](1)
  val baseOk = INPUTS.size == 3 && INPUTS(2).id == SELF.id && SELF.tokens.size == 0 &&
    INPUTS(0).tokens.size == 2 && INPUTS(0).tokens(0) == (vnft, 1L) &&
    CONTEXT.dataInputs.size == 1 && wid.size == 32 && subj.size == 105 &&
    payout >= 100000L && blindOpt.isDefined
  if (baseOk) {
    val bill = CONTEXT.dataInputs(0)
    val blind = blindOpt.get
    val tags = bill.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val info = bill.R7[Coll[Long]].getOrElse(Coll[Long]())
    val grace = byteArrayToLong(subj.slice(97, 105))
    val numsH = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
    val ok = blake2b256(bill.propositionBytes) == subj.slice(0, 32) &&
      bill.tokens.size == 1 && bill.tokens(0) == (subj.slice(32, 64), 1L) &&
      tags.size == 66 && tags.slice(33, 66) == subj.slice(64, 97) &&
      info.size == 3 && info(0) > 0L && info(0) <= 2147481487L &&
      bill.value >= 1000000L && bill.value <= 99000000000000000L &&
      grace >= 0L && grace <= 525600L && HEIGHT.toLong >= info(0) + grace &&
      residual <= 99000000000000000L && residual - bill.value >= payout &&
      blind.getEncoded(0) != 0.toByte && bill.R5[GroupElement].isDefined &&
      bill.R5[GroupElement].get == numsH.exp(residual.toBigInt).multiply(blind)
    sigmaProp(ok) && proveDlog(blind)
  } else sigmaProp(false)
}
