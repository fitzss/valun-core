{
  // Valun V20 Sidecar Slot 4: Zero-Knowledge Blind Credit Tier & AVL+ Non-Revocation Verifier
  // SELF: tokens(0)=(bureauNft,1), R4=tree:AvlTree, R5=Coll[Int](maxTier,minCycles,slashCnt), R6=hot:GroupElement
  val no = sigmaProp(false)
  val act = getVar[Byte](0).get.toInt
  val tree = SELF.R4[AvlTree].get
  val cfg = SELF.R5[Coll[Int]].get
  val hot = SELF.R6[GroupElement].get
  val idx = if (INPUTS(0).id == SELF.id) 0 else 1
  val out = OUTPUTS(idx)
  val tok = SELF.tokens
  val pinOk = idx == 0 ||
    INPUTS(0).R7[Coll[Byte]].get.slice(128, 160) == blake2b256(SELF.propositionBytes)
  val base = INPUTS(idx).id == SELF.id && pinOk && tok.size == 1 && tok(0)._2 == 1L &&
    out.propositionBytes == SELF.propositionBytes && out.value >= SELF.value &&
    out.tokens == tok && out.R6[GroupElement].get == hot
  if (base) {
    val dSelf = tree.digest
    val dOut = out.R4[AvlTree].get.digest
    val outCfg = out.R5[Coll[Int]].get
    val c2 = cfg(2)
    if (act == 1) {
      sigmaProp(outCfg == Coll(cfg(0), cfg(1), c2 + 1) && dOut != dSelf) && proveDlog(hot)
    } else if (dOut == dSelf && outCfg == cfg) {
      val pts = getVar[Coll[GroupElement]](1).get
      val p0 = pts(0)
      val p1 = pts(1)
      val p2 = pts(2)
      val p3 = pts(3)
      if (act == 0) {
        val coh = CONTEXT.dataInputs(0)
        val meta = coh.R5[Coll[Int]].get
        val gens = coh.R6[Coll[GroupElement]].get
        val ws = getVar[Coll[GroupElement]](3).get
        val offs = getVar[Coll[Int]](5).get
        val hRev = gens(0)
        val uPt = pts(4)
        val vPt = pts(5)
        val ePt = pts(6)
        val delta = pts(7)
        val ok = coh.tokens(0)._1 == tok(0)._1 && meta(0) >= 1 && meta(0) <= cfg(0) &&
          meta(1) >= cfg(1) && HEIGHT <= meta(2) && ws.size == c2 &&
          offs.size == c2 + 1 &&
          p3.multiply(gens(1)).multiply(p1).multiply(p2) == p0 &&
          vPt.multiply(delta) == ePt && uPt != pts(8) &&
          (c2 > 0 || tree.get(blake2b256(uPt.getEncoded), getVar[Coll[Byte]](2).get).isEmpty)
        if (ok) {
          val blob = getVar[Coll[Byte]](4).get
          val ringZk = coh.R4[Coll[GroupElement]].get.fold(no, { (z: SigmaProp, nb: GroupElement) =>
            z || proveDlog(p0.multiply(nb))
          })
          val slashZk = ws.indices.fold(sigmaProp(true), { (z: SigmaProp, i: Int) =>
            val w = ws(i)
            val q = decodePoint(tree.get(blake2b256(Coll(115.toByte, i.toByte)), blob.slice(offs(i), offs(i + 1))).get)
            z && sigmaProp(w != vPt) && proveDHTuple(hRev, q, uPt, w)
          })
          ringZk && slashZk && proveDHTuple(uPt, pts(8), vPt, pts(9)) &&
            proveDHTuple(hRev, p3, uPt, ePt) && proveDlog(delta) && proveDlog(p2)
        } else no
      } else if (act == 2) {
        val q = decodePoint(tree.get(getVar[Coll[Byte]](2).get, getVar[Coll[Byte]](3).get).get)
        sigmaProp(p2 != p1) && proveDHTuple(p3, q, p0, p2)
      } else no
    } else no
  } else no
}
