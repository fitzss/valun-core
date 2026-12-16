{
  // R4 cold, hot, treasury. R5 floor, maturity, live (<=31), epoch, gross, quota.
  // R6 liability, R7 module digests (5 x 32B = 160B; Slot 3 in R7[96..128], Slot 4 in R7[128..160]), R8 bill digest, R9 pool digest.
  val a = getVar[Byte](0).getOrElse((-1).toByte).toInt
  val keys = SELF.R4[Coll[GroupElement]].get
  val m = SELF.R5[Coll[Long]].get
  val table = SELF.R7[Coll[Byte]].get
  val first = INPUTS(0).id == SELF.id
  val in1 = INPUTS(1)
  val h1 = blake2b256(in1.propositionBytes)
  val s4 = table.slice(128, 160)
  val base = SELF.tokens(0)._2 == 1L && m(2) <= 31L && SELF.tokens(1)._2 == 33L - m(2) &&
    table.size == 160 && SELF.value >= m(0)
  if (a == 4 || a == 8 || a == 9) {
    val out = OUTPUTS(0)
    val fee = OUTPUTS(1)
    val active = HEIGHT.toLong < m(1) + 2160L
    val sameR4 = out.R4[Coll[GroupElement]] == SELF.R4[Coll[GroupElement]]
    val valid = base && first && (if (a == 4) {
      h1 == s4 && in1.tokens == Coll((SELF.tokens(1)._1, 1L))
    } else {
      INPUTS.size == 2 && OUTPUTS.size == 2 && in1.tokens.size == 0 &&
      in1.propositionBytes.size == 36 && in1.propositionBytes.slice(0,3) == fromBase16("0008cd") &&
      fee.tokens.size == 0 && fee.value == 1000000L &&
      blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
    })
    val custody = if (a == 9) {
      !active && m(2) == 0L && in1.value == fee.value && out.value == SELF.value && out.propositionBytes == proveDlog(keys(0)).propBytes && out.tokens.size == 0
    } else {
      val k = out.R4[Coll[GroupElement]].get
      val valOk = if (a == 4) out.value == SELF.value && sameR4 else (
        out.value >= SELF.value && out.value <= 99000000000000000L &&
        out.value - SELF.value == in1.value - fee.value &&
        k.size == 3 && k(0) == keys(0) && k(2) == keys(2) && k(1).getEncoded(0) != 0.toByte
      )
      active && valOk && out.tokens == SELF.tokens && out.propositionBytes == SELF.propositionBytes &&
      out.R5[Coll[Long]].get == m && out.R6[GroupElement] == SELF.R6[GroupElement] &&
      out.R7[Coll[Byte]].get == table && out.R8[Coll[Byte]] == SELF.R8[Coll[Byte]] &&
      out.R9[Coll[Byte]] == SELF.R9[Coll[Byte]]
    }
    // Only the original cold authority can rotate the hot key or retire.
    if (a != 9 && sameR4) {
      sigmaProp(valid && custody) && (proveDlog(keys(1)) || proveDlog(keys(0)))
    } else sigmaProp(valid && custody) && proveDlog(keys(0))
  } else {
    val pos = first || (a == 2 && INPUTS(2).id == SELF.id)
    sigmaProp(base && pos && a >= 0 && a <= 3 &&
      h1 == table.slice(a * 32, a * 32 + 32) && h1 != s4)
  }
}
