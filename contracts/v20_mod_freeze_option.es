{
  // Dispatch 1. Both branches create a fresh, empty warrant-aware pool preserving Sidecar Slot 3.
  if (INPUTS.size == 3 && OUTPUTS.size == 3) {
  val a = INPUTS(0)
  val mod = OUTPUTS(1)
  val fee = OUTPUTS(2)
  val ch = mod.creationInfo._1
  val heightBytes = 1 + Coll(128,16384,2097152,268435456).filter({ (z: Int) => z <= ch }).size
  val moduleOk = getVar[Byte](0).getOrElse((-1).toByte) == 1.toByte &&
    INPUTS(1).id == SELF.id && SELF.tokens.size == 0 && SELF.value == 2000000L &&
    mod.propositionBytes == SELF.propositionBytes && mod.value == SELF.value && mod.tokens.size == 0 &&
    mod.bytesWithoutRef.size == SELF.propositionBytes.size + heightBytes + 5 &&
    blake2b256(SELF.propositionBytes) == a.R7[Coll[Byte]].get.slice(32,64) &&
    fee.tokens.size == 0 && fee.value == 1000000L &&
    blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val fund = INPUTS(2)
  val signedFund = fund.tokens.size == 0 && fund.propositionBytes.size == 36 &&
    fund.propositionBytes.slice(0,3) == fromBase16("0008cd")
    val out = OUTPUTS(0)
    val keys = a.R4[Coll[GroupElement]].get
    val m = a.R5[Coll[Long]].get
    val live = m(2)
    val now = HEIGHT.toLong
    val due = m(1) + 2160L
    val option = now < due
    val bond = if (option) live * 33554430000L else 0L
    val flag = if (option) 1L else 0L
    val start = if (option) due + 5040L else now
    // Two tokens with single-byte quantities. Skip the two unsigned VLQs,
    // tree, token count and token pairs to read the dense register count.
    val cuts = Coll(128L,16384L,2097152L,268435456L,34359738368L,4398046511104L,562949953421312L,72057594037927936L)
    val off = 69 + out.propositionBytes.size +
      cuts.filter({ (z: Long) => z <= out.value }).size +
      cuts.filter({ (z: Long) => z <= out.creationInfo._1.toLong }).size
    val ok = moduleOk && signedFund && fund.value == bond + 1000000L &&
      live > 0L && live <= 32L && m(1) > 0L && m(1) <= 2147474287L &&
      now >= m(1) && start <= 2147481487L && a.value <= 99000000000000000L &&
      out.value == a.value + bond && out.tokens == a.tokens &&
      blake2b256(out.propositionBytes) == a.R9[Coll[Byte]].get &&
      out.R4[GroupElement].get == keys(2) &&
      out.R5[Coll[Long]].get == Coll(start,live,0L,m(0),flag) &&
      out.R6[Coll[GroupElement]].get.size == 0 &&
      out.R7[Coll[Byte]].get == a.R8[Coll[Byte]].get ++ a.R7[Coll[Byte]].get.slice(96, 128) &&
      out.R8[Coll[Long]].get.size == 0 &&
      out.bytes.size <= 1845 && out.bytes(off) == 5.toByte
    if (option) sigmaProp(ok) && (proveDlog(keys(1)) || proveDlog(keys(0)))
    else sigmaProp(ok)
  } else sigmaProp(false)
}
