{
  // R5 = open, frozen count (or 32 when warrant-aware), verified sum, floor, option.
  // R7 = billPin32 (legacy dark-bill-only) OR billPin32 || slot3Pin32 (64B warrant-aware pool).
  val t = SELF.R4[GroupElement].get
  val m = SELF.R5[Coll[Long]].get
  val owners = SELF.R6[Coll[GroupElement]].get
  val pin = SELF.R7[Coll[Byte]].get
  val faces = SELF.R8[Coll[Long]].get
  val n = faces.size
  val now = HEIGHT.toLong
  val close = m(0) + 2160L
  val pad = 1000000L
  val warrantAware = pin.size == 64
  val billPin = pin.slice(0, 32)
  val out = OUTPUTS(0)
  val b = INPUTS(1)
  val fee = OUTPUTS(OUTPUTS.size - 1)
  val maxClaims = if (warrantAware) 32L else m(1)
  val base = INPUTS(0).id == SELF.id && n == owners.size &&
    (pin.size == 32 || warrantAware) &&
    n.toLong <= maxClaims && m(1) <= 32L && fee.value == pad && fee.tokens.size == 0 &&
    blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")
  val anchor = base && INPUTS.size == 2
  val sponsor = b.tokens.size == 0 && b.propositionBytes.size == 36 &&
    b.propositionBytes.slice(0, 3) == fromBase16("0008cd")
  if (out.propositionBytes == SELF.propositionBytes) {
    // Two tokens with single-byte quantities. Skip the two unsigned VLQs,
    // tree, token count and token pairs to read the dense register count.
    val cuts = Coll(128L,16384L,2097152L,268435456L,34359738368L,4398046511104L,562949953421312L,72057594037927936L)
    val off = 69 + out.propositionBytes.size +
      cuts.filter({ (z: Long) => z <= out.value }).size +
      cuts.filter({ (z: Long) => z <= out.creationInfo._1.toLong }).size
    val sameBase = base && now < close &&
      out.bytes.size <= 1800 + (n + 1) * 45 && out.bytes(off) == 5.toByte &&
      out.R4[GroupElement].get == t && out.R7[Coll[Byte]].get == pin
    if (INPUTS.size == 3 && OUTPUTS.size == 3 && warrantAware) {
      // Warrant registration via Sidecar Slot 3 (`INPUTS(1)` = Slot 3, `INPUTS(2)` = ephemeral predIn).
      val nextOwners = out.R6[Coll[GroupElement]].get
      val nextFaces = out.R8[Coll[Long]].get
      val appended = n.toLong < SELF.tokens(1)._2 - 1L && nextFaces.size == n + 1 && nextOwners.size == n + 1
      val v = if (appended) nextFaces(n) else 0L
      val claimantPk = if (appended) nextOwners(n) else groupGenerator
      sigmaProp(sameBase && appended &&
        blake2b256(b.propositionBytes) == pin.slice(32, 64) &&
        b.tokens == Coll((SELF.tokens(1)._1, 1L)) &&
        INPUTS(2).tokens.size == 0 &&
        out.tokens == SELF.tokens && out.value == SELF.value + pad &&
        v >= 100000L && v <= 99000000000000000L && v % 100000L == 0L &&
        out.R5[Coll[Long]].get == Coll(m(0), m(1), m(2) + v, m(3), m(4)) &&
        nextOwners == owners ++ Coll(claimantPk) &&
        nextFaces == faces ++ Coll(v))
    } else {
      val same = sameBase && INPUTS.size == 2 && OUTPUTS.size == 2
      if (now < m(0)) {
        sigmaProp(same && sponsor && m(4) == 1L && out.value <= 100000000000000000L &&
          out.value >= SELF.value + 100000000L && out.tokens == SELF.tokens &&
          out.R5[Coll[Long]].get == m && out.R6[Coll[GroupElement]].get == owners &&
          out.R8[Coll[Long]].get == faces)
      } else if (n.toLong < maxClaims && out.R8[Coll[Long]].get.size == n + 1) {
        val v = out.R8[Coll[Long]].get(n)
        val auth = SELF.tokens(1)
        sigmaProp(same && blake2b256(b.propositionBytes) == billPin &&
          // The pinned bill checks auth, singleton, grace, range and both proofs.
          out.tokens.size == 2 && out.tokens(0) == SELF.tokens(0) &&
          out.tokens(1)._1 == auth._1 && out.tokens(1)._2 == auth._2 + 1L &&
          out.value == SELF.value + pad &&
          out.R5[Coll[Long]].get == Coll(m(0), m(1), m(2) + v, m(3), m(4)) &&
          out.R6[Coll[GroupElement]].get == owners ++ Coll(b.R5[GroupElement].get) &&
          out.R8[Coll[Long]].get == faces ++ Coll(v))
      } else sigmaProp(false)
    }
  } else if (if (warrantAware) now >= close else (now >= close || n.toLong == m(1))) {
    val l = m(2)
    val interest = (l / 50L) * m(4)
    val rawAvail = SELF.value - m(3) - n.toLong * pad
    val senior = if (m(4) == 1L && rawAvail >= interest) 1L else 0L
    val available = rawAvail - (l / 50L) * senior
    val principal = if (available < l) available else l
    val den = if (l == 0L) 1L else l
    val paid = OUTPUTS.slice(1, n + 1).fold(0L, { (s: Long, p: Box) => s + p.value })
    sigmaProp(anchor && sponsor && b.value == pad && now >= m(0) && available >= 0L &&
      OUTPUTS.size == n + 2 && OUTPUTS.forall({ (o: Box) => o.tokens.size == 0 }) &&
      out.propositionBytes == proveDlog(t).propBytes && out.value == SELF.value - paid &&
      faces.indices.forall({ (i: Int) =>
        val p = OUTPUTS(i + 1)
        val v = faces(i)
        (p.value - pad - (v / 50L) * senior).toBigInt == principal.toBigInt * v.toBigInt / den.toBigInt &&
          p.propositionBytes == proveDlog(owners(i)).propBytes
      }))
  } else sigmaProp(false)
}
