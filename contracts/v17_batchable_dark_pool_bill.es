{
  // Valun V17: Batchable Zero-Knowledge Dark-Pool Commercial Bill (Unmodified Ergo 6.0.8 L1 Sigma Protocol!)
  //
  // Upgrades V15 for O(1) Multi-Bill Atomic Batch Settlement (`1..K` hidden bills retired simultaneously
  // in ONE Ergo L1 transaction alongside `v17_btc_spv_batch_dark_bank.es` Action 3!):
  //   - Path 1 (`action == 1`, Selective Pedersen Opening & Atomic Batch Settlement) is evaluated FIRST
  //     with ZERO `INPUTS(0)` restriction and ZERO `out0.R4..R9` register reads — eliminating both the
  //     1-bill-per-TX bottleneck AND Scala `ergo-6.0.8` `ExtractRegisterAs` cross-contract type collisions!
  //   - Paths 0 (ZK Confidential Split), 2 (1-of-4 Anonymous CDS Ring Factoring), and 3 (Chaum-Pedersen
  //     `proveDHTuple` Viewing-Key Audit) remain strictly identical in privacy guarantees and require
  //     `OUTPUTS(0).propositionBytes == SELF.propositionBytes` (100% mutually exclusive with V17 Bank Vault
  //     Action 3, guaranteeing no bill can ever be falsely retired via factoring or split!).
  //
  // NUMS Secondary Generator H on secp256k1 (zero trapdoor):
  //   024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53
  //
  // Box Layout:
  //   R4: Coll[Byte]         (33B) — ephemeralR33 (DH stealth ephemeral pubkey for viewing-key scan)
  //   R5: GroupElement             — stealthBenefPk (unlinkable one-time stealth spend pubkey)
  //   R6: GroupElement             — pedersenC = v*H + r*G (confidential bill face value commitment)
  //   R7: Coll[GroupElement] (4)   — [house0, house1, house2, house3] (1-of-4 Acceptance House ring)
  //   R8: Coll[Byte]         (32B) — saltedSpecHash (blake2b256(salt || workSpec))
  //   R9: Coll[Byte]         (72B) — encryptedViewingNote (decryptable ONLY by Zcash-style view_sk)
  //
  // Context Variables:
  //   #0: Byte         — action (0=zk_split, 1=batchable_open_settle, 2=1of4_ring_factor, 3=dht_view_audit)
  //   #1: GroupElement — deltaRPoint (0) | rBlindPoint (1) | viewPk (3)
  //   #2: Long         — openedValue (1)
  //   #3: GroupElement — sharedSecretS (3)

  val pedersenH = decodePoint(fromBase16("024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"))
  val action    = getVar[Byte](0).getOrElse((-1).toByte)

  val ephemR         = SELF.R4[Coll[Byte]].get
  val stealthBenefPk = SELF.R5[GroupElement].get
  val pedersenC      = SELF.R6[GroupElement].get
  val houseRing      = SELF.R7[Coll[GroupElement]].get
  val saltedSpec     = SELF.R8[Coll[Byte]].get
  val encNote        = SELF.R9[Coll[Byte]].get

  val shapeValid =
    ephemR.size == 33 &&
    houseRing.size == 4 &&
    saltedSpec.size == 32 &&
    encNote.size >= 72

  val var1Opt  = getVar[GroupElement](1)
  val var1Pt   = var1Opt.getOrElse(groupGenerator)
  val var2Opt  = getVar[Long](2)
  val var2Long = var2Opt.getOrElse(0L)
  val out0     = OUTPUTS(0)

  if (action == 1.toByte) {
    // Path 1: Batchable Selective Pedersen Opening & Verified L1 Settlement!
    // Zero `INPUTS(0)` restriction -> K bills settle atomically in ONE transaction alongside V17 Bank Vault!
    // Zero `out0.R4..R9` reads -> 100% Scala ergo-6.0.8 composable with ANY settlement vault or P2PK box!
    val safeOpenVal = if (var2Long > 0L) var2Long else 1L
    val openedOk =
      shapeValid &&
      var1Opt.isDefined &&
      var2Opt.isDefined &&
      var2Long > 0L &&
      pedersenC == pedersenH.exp(safeOpenVal.toBigInt).multiply(var1Pt) &&
      out0.value >= var2Long

    sigmaProp(openedOk) && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
  } else {
    val baseValid = shapeValid && INPUTS(0).id == SELF.id
    val var3Opt   = getVar[GroupElement](3)
    val var3Pt    = var3Opt.getOrElse(groupGenerator)

    val hasOut1   = OUTPUTS.size >= 2
    val out1      = if (hasOut1) OUTPUTS(1) else out0

    val out0R4    = out0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val out0R5Opt = out0.R5[GroupElement]
    val out0R5    = out0R5Opt.getOrElse(groupGenerator)
    val out0R6Opt = out0.R6[GroupElement]
    val out0R6    = out0R6Opt.getOrElse(groupGenerator)
    val out0R7    = out0.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
    val out0R8    = out0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
    val out0R9    = out0.R9[Coll[Byte]].getOrElse(Coll[Byte]())

    val out1R4    = out1.R4[Coll[Byte]].getOrElse(Coll[Byte]())
    val out1R5Opt = out1.R5[GroupElement]
    val out1R6Opt = out1.R6[GroupElement]
    val out1R6    = out1R6Opt.getOrElse(groupGenerator)
    val out1R7    = out1.R7[Coll[GroupElement]].getOrElse(Coll[GroupElement]())
    val out1R8    = out1.R8[Coll[Byte]].getOrElse(Coll[Byte]())
    val out1R9    = out1.R9[Coll[Byte]].getOrElse(Coll[Byte]())

    if (!baseValid) {
      sigmaProp(false)
    } else if (action == 0.toByte) {
      // Path 0: ZK Confidential Pedersen Split / Partial Endorsement (`C_in == C_out0 * C_out1 * deltaR`)
      val splitPreserved =
        hasOut1 &&
        var1Opt.isDefined &&
        out0.propositionBytes == SELF.propositionBytes &&
        out1.propositionBytes == SELF.propositionBytes &&
        out0.value + out1.value >= SELF.value &&
        out0.tokens == SELF.tokens &&
        out0R4.size == 33 &&
        out1R4.size == 33 &&
        out0R5Opt.isDefined &&
        out1R5Opt.isDefined &&
        out0R6Opt.isDefined &&
        out1R6Opt.isDefined &&
        out0R7 == houseRing &&
        out1R7 == houseRing &&
        out0R8 == saltedSpec &&
        out1R8 == saltedSpec &&
        out0R9.size >= 72 &&
        out1R9.size >= 72 &&
        pedersenC == out0R6.multiply(out1R6).multiply(var1Pt)

      sigmaProp(splitPreserved) && proveDlog(var1Pt) && proveDlog(stealthBenefPk)
    } else if (action == 2.toByte) {
      // Path 2: Anonymous 1-of-4 Acceptance House CDS Ring Factoring (`COR` Sigma ring!)
      val ringFactorPreserved =
        out0.propositionBytes == SELF.propositionBytes &&
        out0.value >= SELF.value &&
        out0.tokens == SELF.tokens &&
        out0R4.size == 33 &&
        out0R5Opt.isDefined &&
        out0R5 != stealthBenefPk &&
        out0R6Opt.isDefined &&
        out0R6 == pedersenC &&
        out0R7 == houseRing &&
        out0R8 == saltedSpec &&
        out0R9.size >= 72

      val anonymousHouseRing =
        proveDlog(houseRing(0)) ||
        proveDlog(houseRing(1)) ||
        proveDlog(houseRing(2)) ||
        proveDlog(houseRing(3))

      sigmaProp(ringFactorPreserved) && anonymousHouseRing && proveDlog(stealthBenefPk)
    } else if (action == 3.toByte) {
      // Path 3: Native Ergo Chaum-Pedersen Viewing-Key Selective-Disclosure Audit (`proveDHTuple`)
      val unchanged =
        var1Opt.isDefined &&
        var3Opt.isDefined &&
        out0.propositionBytes == SELF.propositionBytes &&
        out0.value >= SELF.value &&
        out0.tokens == SELF.tokens &&
        out0R4 == ephemR &&
        out0R5Opt.isDefined &&
        out0R5 == stealthBenefPk &&
        out0R6Opt.isDefined &&
        out0R6 == pedersenC &&
        out0R7 == houseRing &&
        out0R8 == saltedSpec &&
        out0R9 == encNote

      val ephemPt = decodePoint(ephemR)
      sigmaProp(unchanged) && proveDHTuple(groupGenerator, ephemPt, var1Pt, var3Pt)
    } else {
      sigmaProp(false)
    }
  }
}
