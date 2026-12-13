{
  // Valun V03R: Anti-Omission Shared Reserve Covenant (Solves Upstream basis.es 2,160-Block Flaw)
  //
  // Three breakthroughs over upstream basis.es:
  // 1. Eliminates reserve-side AVL+ witness dependency via immutable R5 creditor roster (K slots * 41B)
  //    and publicly readable R6 cumulative redeemed counters [p_0 .. p_{K-1}].
  // 2. Pins absolute immutable heights R8 = [openingHeight, maturityHeight (M), refundHeight (R = M + 6480)]
  //    at genesis so a malicious tracker cannot infinitely reset emergency windows via box refreshes.
  // 3. Short-circuits tracker AVL lookup completely when trackerDisabled OR HEIGHT >= M + 2160
  //    (4,320-block guaranteed tracker-free direct exit), AND adds action #1 atomic cooperative clear(i, x)
  //    to extinguish multilateral cleared headroom on-chain without moving reserve ERG.
  //
  // Box layout:
  //   tokens(0): (reserveNFT, 1L)
  //   R4: GroupElement - issuer pubkey X
  //   R5: Coll[Byte]   - immutable packed roster: K * 41 bytes (creditorKey33 || creditLimit8 BE)
  //   R6: Coll[Long]   - publicly readable redeemed/cleared counters [p_0 .. p_{K-1}]
  //   R7: Coll[Byte]   - 99-byte descriptor: 0x03 || AssetRef33(33B) || TrackerRef33(33B) || cohortId32(32B)
  //   R8: Coll[Int]    - [openingHeight, maturityHeight (M), refundHeight (R = M + 6480)]
  //
  // Context variables:
  //   #0: Byte       - v = action * 10 + outIdx (action: 0=claim, 1=coop_clear, 2=topup, 3=retire)
  //   #1: Int        - slotIdx (0 <= slotIdx < R6.size)
  //   #2: Coll[Byte] - issuer 65-byte Strong Fiat-Shamir Schnorr signature A33 || z32
  //   #3: Long       - totalDebt (action 0) or clearDelta x (action 1)
  //   #4: Long       - timestampMs (action 0)
  //   #5: Coll[Byte] - optional tracker AVL lookup proof (ONLY evaluated on fast path when HEIGHT < M + 2160)

  val v = getVar[Byte](0).get
  val action = v / 10
  val outIdx = v % 10

  val issuer = SELF.R4[GroupElement].get
  val roster = SELF.R5[Coll[Byte]].get
  val counters = SELF.R6[Coll[Long]].get
  val descriptor = SELF.R7[Coll[Byte]].get
  val heights = SELF.R8[Coll[Int]].get

  val maturityHeight = heights(1)
  val refundHeight = heights(2)
  val minOperatingFloor = 2000000L // 0.002 ERG operating floor

  val reserveNftId = SELF.tokens(0)._1
  val uniqueReserveInput = INPUTS.filter({ (in: Box) =>
    in.tokens.size > 0 && in.tokens(0)._1 == reserveNftId
  }).size == 1

  if (action == 3) {
    // Post-refund issuer retirement (only after guaranteed 4,320-block direct claim window ends)
    sigmaProp(uniqueReserveInput && HEIGHT >= refundHeight) && proveDlog(issuer)
  } else {
    val selfOut = OUTPUTS(outIdx)
    val selfPreserved =
      uniqueReserveInput &&
      selfOut.propositionBytes == SELF.propositionBytes &&
      selfOut.tokens.size == SELF.tokens.size &&
      selfOut.tokens(0) == SELF.tokens(0) &&
      selfOut.R4[GroupElement].get == issuer &&
      selfOut.R5[Coll[Byte]].get == roster &&
      selfOut.R7[Coll[Byte]].get == descriptor &&
      selfOut.R8[Coll[Int]].get == heights &&
      selfOut.value >= minOperatingFloor

    if (action == 2) {
      // Permissionless reserve top-up
      sigmaProp(
        selfPreserved &&
        selfOut.R6[Coll[Long]].get == counters &&
        selfOut.value > SELF.value
      )
    } else if (action == 0 || action == 1) {
      val slotIdx = getVar[Int](1).get
      val slotCount = counters.size
      val validSlot = (slotIdx >= 0) && (slotIdx < slotCount) && (roster.size == slotCount * 41)

      val off = slotIdx * 41
      val creditorBytes = roster.slice(off, off + 33)
      val slotLimit = byteArrayToLong(roster.slice(off + 33, off + 41))
      val creditor = decodePoint(creditorBytes)
      val prevPaid = counters(slotIdx)

      val outCounters = selfOut.R6[Coll[Long]].get
      val sameLen = outCounters.size == slotCount

      if (action == 0) {
        // Claim path: Fast tracker-attested (M <= H < M + 2160) OR Tracker-free Direct Claim (H >= M + 2160)
        val totalDebt = getVar[Long](3).get
        val timestampMs = getVar[Long](4).get
        val issuerSig = getVar[Coll[Byte]](2).get

        val reserveRef = Coll(3.toByte) ++ reserveNftId
        val assetRef = descriptor.slice(1, 34)
        val trackerRef = descriptor.slice(34, 67)
        val cohortId = descriptor.slice(67, 99)

        val message = blake2b256(
          reserveRef ++
          assetRef ++
          trackerRef ++
          cohortId ++
          issuer.getEncoded ++
          creditorBytes ++
          longToByteArray(totalDebt) ++
          longToByteArray(timestampMs)
        )

        val g: GroupElement = groupGenerator
        val aBytes = issuerSig.slice(0, 33)
        val zBytes = issuerSig.slice(33, 65)
        val aPoint = decodePoint(aBytes)
        val zInt = byteArrayToBigInt(zBytes)
        val eBytes = blake2b256(aBytes ++ message ++ issuer.getEncoded)
        val eInt = byteArrayToBigInt(eBytes)
        val validIssuerSig = (issuerSig.size == 65) && (g.exp(zInt) == aPoint.multiply(issuer.exp(eInt)))

        // Short-circuit: when trackerless OR HEIGHT >= maturityHeight + 2160, NEVER evaluate dataInputs or tracker AVL!
        val trackerDisabled = trackerRef(0) == 0.toByte
        val directWindowOpen = trackerDisabled || (HEIGHT >= maturityHeight + 2160)
        val trackerOk = if (directWindowOpen) {
          true
        } else {
          val trackerBox = CONTEXT.dataInputs(0)
          val expectedTrackerNft = trackerRef.slice(1, 33)
          val trackerTree = trackerBox.R5[AvlTree].get
          val lookupProof = getVar[Coll[Byte]](5).get
          val debtKey = blake2b256(issuer.getEncoded ++ creditorBytes)
          val committedBytes = trackerTree.get(debtKey, lookupProof).get
          (trackerBox.tokens(0)._1 == expectedTrackerNft) && (byteArrayToLong(committedBytes) == totalDebt)
        }

        val redeemed = SELF.value - selfOut.value
        val headroom = totalDebt - prevPaid
        val validRedeem =
          (HEIGHT >= maturityHeight) &&
          (HEIGHT < refundHeight) &&
          (totalDebt <= slotLimit) &&
          (prevPaid < totalDebt) &&
          (redeemed > 0L) &&
          (redeemed <= headroom)

        val expectedCounters = counters.updated(slotIdx, prevPaid + redeemed)
        val countersUpdated = sameLen && (outCounters == expectedCounters)

        // Strict output binding: OUTPUTS(outIdx + 1) pays exact redeemed amount to creditor P2PK
        val payoutOut = OUTPUTS(outIdx + 1)
        val payoutOk = (payoutOut.propositionBytes == proveDlog(creditor).propBytes) && (payoutOut.value >= redeemed)

        sigmaProp(
          selfPreserved &&
          validSlot &&
          validRedeem &&
          validIssuerSig &&
          trackerOk &&
          countersUpdated &&
          payoutOk
        ) && proveDlog(creditor)
      } else {
        // Action == 1: Atomic Cooperative Multilateral Clearing counter advancement clear(i, x)
        // Extinguish cleared debt headroom x on-chain WITHOUT moving any reserve ERG!
        // Signed-Long overflow guard: check `clearDelta <= slotLimit - prevPaid` (never `prevPaid + clearDelta`).
        val clearDelta = getVar[Long](3).get
        val validClear =
          (clearDelta > 0L) &&
          (prevPaid <= slotLimit) &&
          (clearDelta <= slotLimit - prevPaid) &&
          (selfOut.value >= SELF.value)
        val expectedCounters = counters.updated(slotIdx, prevPaid + clearDelta)
        val countersUpdated = sameLen && (outCounters == expectedCounters)

        sigmaProp(selfPreserved && validSlot && validClear && countersUpdated) &&
          proveDlog(issuer) && proveDlog(creditor)
      }
    } else {
      sigmaProp(false)
    }
  }
}
