{
  // Dispatch 3 (pinned in vault R7[96..128] and warrant-aware pool R7[32..64]): Universal Surety Kernel.
  // R4 = vaultNftId32, R5 = insert-only spent-warrant AvlTree, R6 = [lastDisputeH, epochPaid, maxEpochCap],
  // R7 = immutable 2-of-3 FROST quorumPk. Singleton token = (vault.tokens(1)._1, 1L).
  // Branches:
  //   A (vault -> vault, OUTPUTS.size == 4): steady-state payout within 720-block cap & reserve headroom.
  //   B (vault -> warrant-aware pool, OUTPUTS.size == 4): surge freeze preserving Sidecar Slot 3 alive.
  //   C (pool -> pool, OUTPUTS.size == 3): concurrent breached warrant registration onto live pool.
  if (INPUTS.size == 3 && (OUTPUTS.size == 4 || OUTPUTS.size == 3)) {
    val a = INPUTS(0)
    val predIn = INPUTS(2)
    val out = OUTPUTS(0)
    val mod = OUTPUTS(1)
    val fee = OUTPUTS(OUTPUTS.size - 1)
    val table = a.R7[Coll[Byte]].get
    val m = a.R5[Coll[Long]].get
    val st = SELF.R6[Coll[Long]].get
    val quorumPk = SELF.R7[GroupElement].get
    val spentTree = SELF.R5[AvlTree].get
    val warrantOpt = getVar[Coll[Byte]](1)
    val avlOpt = getVar[Coll[Byte]](2)
    val payout = getVar[Long](3).getOrElse(0L)
    val now = HEIGHT.toLong
    val vaultNft = a.tokens(0)._1
    val isPool = table.size == 64
    val selfHash = blake2b256(SELF.propositionBytes)

    val shapesOk = getVar[Byte](0).getOrElse((-1).toByte) == 3.toByte &&
      warrantOpt.isDefined && avlOpt.isDefined &&
      INPUTS(1).id == SELF.id && a.tokens.size == 2 && a.tokens(0)._2 == 1L &&
      SELF.tokens == Coll((a.tokens(1)._1, 1L)) && SELF.value == 2000000L &&
      ((table.size == 160 && m.size == 6 && OUTPUTS.size == 4 && selfHash == table.slice(96, 128)) ||
       (isPool && m.size == 5 && OUTPUTS.size == 3 && selfHash == table.slice(32, 64))) &&
      SELF.R4[Coll[Byte]].get == vaultNft && quorumPk.getEncoded(0) != 0.toByte &&
      spentTree.enabledOperations == 1.toByte && spentTree.keyLength == 32 &&
      spentTree.valueLengthOpt.getOrElse(0) == 1 &&
      st.size == 3 && warrantOpt.get.size == 178 && predIn.tokens.size == 0 &&
      predIn.R6[Coll[Byte]].isDefined &&
      fee.tokens.size == 0 && fee.value == 1000000L &&
      blake2b256(fee.propositionBytes) == fromBase16("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")

    if (shapesOk) {
      val warrant = warrantOpt.get
      val avlProof = avlOpt.get
      val warrantId = warrant.slice(0, 32)
      val claimantBytes = warrant.slice(32, 65)
      val payoutCap = byteArrayToLong(warrant.slice(65, 73))
      val expiryH = byteArrayToLong(warrant.slice(73, 81))
      val sig = warrant.slice(113, 178)

      val pkOk = claimantBytes(0) == 2.toByte || claimantBytes(0) == 3.toByte
      val claimantPk = if (pkOk) decodePoint(claimantBytes) else groupGenerator
      val secpD = byteArrayToBigInt(fromBase16("014551231950b75fc4402da1732fc9bebf"))
      val sigOk = sig(0) == 2.toByte || sig(0) == 3.toByte
      val aPt = if (sigOk) decodePoint(sig.slice(0, 33)) else groupGenerator
      val msg = blake2b256(fromBase16("76616c756e2d77617272616e742f31") ++ vaultNft ++ warrant.slice(0, 113))
      val eBytes = blake2b256(sig.slice(0, 33) ++ msg ++ quorumPk.getEncoded)
      val zS = byteArrayToBigInt(sig.slice(33, 65))
      val zR = if (sig(33) < 0.toByte) zS + secpD else zS
      val zOk = if (sig(33) < 0.toByte) zR < 0L.toBigInt else zR > 0L.toBigInt
      val eS = byteArrayToBigInt(eBytes)
      val eR = if (eBytes(0) < 0.toByte) eS + secpD else eS
      val eOk = eR != 0L.toBigInt
      val lhs = if (!zOk) groupGenerator else if (zR < 0L.toBigInt) groupGenerator.exp(-zR).negate else groupGenerator.exp(zR)
      val ePt = if (!eOk) groupGenerator else if (eR < 0L.toBigInt) quorumPk.exp(-eR).negate else quorumPk.exp(eR)

      val preOk = pkOk && claimantPk.getEncoded(0) != 0.toByte &&
        sigOk && aPt.getEncoded(0) != 0.toByte && zOk && eOk &&
        lhs == aPt.multiply(ePt) &&
        warrantId.exists({ (b: Byte) => b != 0.toByte }) &&
        warrantId.exists({ (b: Byte) => b != (-1).toByte }) &&
        warrantId == blake2b256(vaultNft ++ claimantBytes ++ predIn.R6[Coll[Byte]].get) &&
        blake2b256(predIn.propositionBytes) == warrant.slice(81, 113) &&
        predIn.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == warrantId &&
        predIn.R5[Coll[Byte]].getOrElse(Coll[Byte]()) == vaultNft &&
        predIn.R7[Long].getOrElse(-1L) == payout &&
        now <= expiryH &&
        st(0) >= 0L && now >= st(0) && st(1) >= 0L && st(2) >= 100000L && st(1) <= st(2) &&
        payoutCap >= 100000L && payoutCap <= 99000000000000000L && payoutCap % 100000L == 0L &&
        payout >= 100000L && payout <= payoutCap && payout % 100000L == 0L

      if (preOk) {
        val nextTreeOpt = spentTree.insert(Coll((warrantId, Coll(1.toByte))), avlProof)
        val ch = mod.creationInfo._1
        val hBytes = 1 + Coll(128,16384,2097152,268435456).filter({ (z: Int) => z <= ch }).size
        val modBaseOk = nextTreeOpt.isDefined &&
          mod.propositionBytes == SELF.propositionBytes &&
          mod.value == 2000000L && mod.tokens == SELF.tokens &&
          mod.R4[Coll[Byte]].get == vaultNft && mod.R5[AvlTree].get == nextTreeOpt.get &&
          mod.R7[GroupElement].get == quorumPk &&
          mod.bytes.size <= 3000 && mod.bytes(37 + SELF.propositionBytes.size + hBytes) == 4.toByte

        val branchOk = if (isPool) {
          // Branch C: Register concurrent breached warrant onto live warrant-aware liquidation pool.
          val nextOwners = out.R6[Coll[GroupElement]].get
          val nextFaces = out.R8[Coll[Long]].get
          val n = a.R8[Coll[Long]].get.size
          modBaseOk && mod.R6[Coll[Long]].get == st &&
            now < m(0) + 2160L && n.toLong < a.tokens(1)._2 - 1L && predIn.value == 2000000L &&
            out.propositionBytes == a.propositionBytes &&
            nextOwners.size == n + 1 && nextFaces.size == n + 1 &&
            nextOwners(n) == claimantPk && nextFaces(n) == payout
        } else {
          val pay = OUTPUTS(2)
          val due = m(1) + 2160L
          val vaultOk = now < due &&
            pay.propositionBytes == proveDlog(claimantPk).propBytes && pay.tokens.size == 0 &&
            m(0) >= 2000000L && m(1) > 0L && m(1) <= 2147474287L &&
            m(2) >= 0L && m(2) <= 31L && a.value >= m(0) && a.value <= 99000000000000000L
          val effPaid = if (st(1) == 0L || now >= st(0) + 720L) 0L else st(1)
          val capRoom = st(2) - effPaid
          val encumbered = m(0) + m(2) * 1677721500000L
          if (vaultOk && out.propositionBytes == a.propositionBytes) {
            // Branch A: Steady-state immediate payout from live vault.
            modBaseOk && mod.R6[Coll[Long]].get == Coll(now, effPaid + payout, st(2)) &&
              predIn.value >= 2000000L &&
              payout <= capRoom && a.value - encumbered >= payout &&
              out.value == a.value - payout && out.tokens == a.tokens &&
              out.R4[Coll[GroupElement]] == a.R4[Coll[GroupElement]] &&
              out.R5[Coll[Long]].get == m && out.R6[GroupElement] == a.R6[GroupElement] &&
              out.R7[Coll[Byte]] == a.R7[Coll[Byte]] && out.R8[Coll[Byte]] == a.R8[Coll[Byte]] &&
              out.R9[Coll[Byte]] == a.R9[Coll[Byte]] &&
              pay.value == payout + predIn.value - 1000000L
          } else if (vaultOk && blake2b256(out.propositionBytes) == a.R9[Coll[Byte]].get) {
            // Branch B: Surge freeze -> warrant-aware pool, preserving Sidecar Slot 3 alive!
            val freeRoom = if (a.value > encumbered) a.value - encumbered else 0L
            val rawImm = if (capRoom < freeRoom) capRoom else freeRoom
            val immPay = (rawImm / 100000L) * 100000L
            val excess = payout - immPay
            val extraBond = predIn.value - 3000000L
            val optFlag = if ((a.value - immPay - m(0)) + extraBond >= (excess / 50L) + m(2) * 33554430000L) 1L else 0L
            val openH = if (optFlag == 1L) due + 5040L else due
            val cuts = Coll(128L,16384L,2097152L,268435456L,34359738368L,4398046511104L,562949953421312L,72057594037927936L)
            val poolOff = 69 + out.propositionBytes.size +
              cuts.filter({ (z: Long) => z <= out.value }).size +
              cuts.filter({ (z: Long) => z <= out.creationInfo._1.toLong }).size
            modBaseOk && mod.R6[Coll[Long]].get == Coll(now, effPaid + immPay, st(2)) &&
              predIn.value >= 3000000L && predIn.value <= 1000000000000000L &&
              (payout > capRoom || a.value - encumbered < payout) &&
              excess >= 100000L && openH <= 2147481487L &&
              out.value == a.value - immPay + 1000000L + extraBond &&
              out.tokens == a.tokens &&
              out.R4[GroupElement].get == a.R4[Coll[GroupElement]].get(2) &&
              out.R5[Coll[Long]].get == Coll(openH, 32L, excess, m(0), optFlag) &&
              out.R6[Coll[GroupElement]].get == Coll(claimantPk) &&
              out.R7[Coll[Byte]].get == a.R8[Coll[Byte]].get ++ table.slice(96, 128) &&
              out.R8[Coll[Long]].get == Coll(excess) &&
              out.bytes.size <= 1890 && out.bytes(poolOff) == 5.toByte &&
              pay.value == immPay + 1000000L
          } else false
        }
        sigmaProp(branchOk) && proveDlog(claimantPk)
      } else sigmaProp(false)
    } else sigmaProp(false)
  } else sigmaProp(false)
}
