{
  // Valun V20 Sidecar Slot 4: Zero-Knowledge Blind Credit Tier & AVL+ Non-Revocation Verifier
  // SELF: tokens(0)=(billAuth,1), R4=tree:AvlTree, R5=Coll[Int](maxTier,minCycles,slashCnt), R6=hot:GroupElement
  val no = sigmaProp(false)
  val act = getVar[Byte](0).get.toInt
  val tree = SELF.R4[AvlTree].get
  val cfg = SELF.R5[Coll[Int]].get
  val hot = SELF.R6[GroupElement].get
  val in0 = INPUTS(0)
  val idx = if (in0.id == SELF.id) 0 else 1
  val out = OUTPUTS(idx)
  val ob = out.bytesWithoutRef
  val os = ob.size
  val out0 = OUTPUTS(0)
  val tok = SELF.tokens
  val outTree = out.R4[AvlTree].get
  val pinOk = idx == 0 || (act == 0 && tok(0)._1 == in0.tokens(1)._1 &&
    in0.R7[Coll[Byte]].get.slice(128, 160) == blake2b256(SELF.propositionBytes) &&
    out0.propositionBytes == in0.propositionBytes && out0.value == in0.value &&
    out0.tokens == in0.tokens)
  val base = INPUTS(idx).id == SELF.id && pinOk &&
    tok.size == 1 && tok(0)._2 == 1L &&
    out.propositionBytes == SELF.propositionBytes && out.value >= SELF.value &&
    out.tokens == tok && out.R6[GroupElement].get == hot && os <= 956 &&
    ob.slice(os - 33, os) == hot.getEncoded
  if (base) {
    val outCfg = out.R5[Coll[Int]].get
    val c2 = cfg(2)
    if (act == 1) {
      sigmaProp(outCfg == cfg.updated(2, c2 + 1) && outTree.digest != tree.digest &&
        outTree.keyLength == 32) && proveDlog(hot)
    } else if (outTree == tree && outCfg == cfg && (act == 0 || act == 2)) {
      val coh = CONTEXT.dataInputs(0)
      val hRev = coh.R6[GroupElement].get
      val pts = getVar[Coll[GroupElement]](1).get
      val ws = getVar[Coll[GroupElement]](3).get
      val prfs = getVar[Coll[Coll[Byte]]](4).get
      val uPt = pts(4)
      val vPt = pts(5)
      val slashZk = ws.indices.fold(sigmaProp(true), { (z: SigmaProp, i: Int) =>
        val w = ws(i)
        val k = if (act == 2) getVar[Int](2).get else i
        val q = decodePoint(tree.get(blake2b256(longToByteArray(k.toLong)), prfs(i)).get)
        z && sigmaProp(w != vPt) && proveDHTuple(hRev, q, uPt, w)
      })
      val rest = if (act == 2) sigmaProp(true) else {
        val meta = coh.R5[Coll[Int]].get
        val p0 = pts(0)
        val p1 = pts(1)
        val p3 = pts(3)
        val ePt = pts(6)
        val delta = pts(7)
        val ringZk = coh.R4[Coll[GroupElement]].get.fold(no, { (z: SigmaProp, nb: GroupElement) =>
          z || proveDlog(p0.multiply(nb))
        })
        sigmaProp(meta(0) >= 1 && meta(0) <= cfg(0) &&
          meta(1) >= cfg(1) && HEIGHT <= meta(2) &&
          p3.multiply(coh.R7[GroupElement].get) == p0 && vPt.multiply(delta) == ePt && uPt != p1) &&
          ringZk && proveDHTuple(uPt, p1, vPt, pts(2)) &&
          proveDHTuple(hRev, p3, uPt, ePt) && proveDlog(delta)
      }
      sigmaProp(coh.tokens == tok && coh.propositionBytes.size == 36 &&
        ws.size == (if (act == 2) 1 else c2) && uPt.multiply(uPt) != uPt) && slashZk && rest
    } else no
  } else no
}
