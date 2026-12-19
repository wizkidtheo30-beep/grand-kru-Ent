const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ADMIN_EMAIL = "wizkidtheo30@gmail.com";
const ADMIN_UID = "admin_owner_1";
const FAN_UID = "fan_alice_1";
const ARTIST_UID = "artist_bob_1";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function adminCtx() {
  return testEnv.authenticatedContext(ADMIN_UID, {
    email: ADMIN_EMAIL,
    email_verified: true,
  });
}

function unverifiedAdminSpoofCtx() {
  return testEnv.authenticatedContext("spoofer_99", {
    email: ADMIN_EMAIL,
    email_verified: false,
  });
}

function fanCtx() {
  return testEnv.authenticatedContext(FAN_UID, {
    email: "alice@example.com",
    email_verified: true,
  });
}

function artistCtx() {
  return testEnv.authenticatedContext(ARTIST_UID, {
    email: "bob@example.com",
    email_verified: true,
  });
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) await testEnv.cleanup();
});

beforeEach(async () => {
  if (testEnv) await testEnv.clearFirestore();
});

test("Unauthenticated users cannot read or write profiles or music", async () => {
  const unauth = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauth.collection("profiles").doc(FAN_UID).get());
  await assertFails(unauth.collection("music").where("published", "==", true).get());
  await assertFails(unauth.collection("payment_submissions").get());
});

test("Self-registration forbids ADMIN role and email spoofing", async () => {
  const now = new Date(Date.now() - 1000);
  // Fan cannot register as ADMIN
  await assertFails(
    fanCtx().firestore().collection("profiles").doc(FAN_UID).set({
      uid: FAN_UID,
      displayName: "Alice Fan",
      email: "alice@example.com",
      role: "ADMIN",
      createdAt: now,
      updatedAt: now,
    })
  );
  // Spoofer with unverified email cannot become ADMIN
  await assertFails(
    unverifiedAdminSpoofCtx().firestore().collection("profiles").doc("spoofer_99").set({
      uid: "spoofer_99",
      displayName: "Spoofer",
      email: ADMIN_EMAIL,
      role: "ADMIN",
      createdAt: now,
      updatedAt: now,
    })
  );
  // Fan can register as FAN
  await assertSucceeds(
    fanCtx().firestore().collection("profiles").doc(FAN_UID).set({
      uid: FAN_UID,
      displayName: "Alice Fan",
      email: "alice@example.com",
      role: "FAN",
      county: "Grand Kru",
      createdAt: now,
      updatedAt: now,
    })
  );
  // Verified owner can register as ADMIN
  await assertSucceeds(
    adminCtx().firestore().collection("profiles").doc(ADMIN_UID).set({
      uid: ADMIN_UID,
      displayName: "Platform Owner",
      email: ADMIN_EMAIL,
      role: "ADMIN",
      createdAt: now,
      updatedAt: now,
    })
  );
});

test("PII isolation: fan cannot read another user's profile or list all profiles", async () => {
  const now = new Date(Date.now() - 1000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("profiles").doc(ARTIST_UID).set({
      uid: ARTIST_UID,
      displayName: "Bob",
      email: "bob@example.com",
      role: "ARTIST",
      createdAt: now,
      updatedAt: now,
    });
  });
  await assertFails(fanCtx().firestore().collection("profiles").doc(ARTIST_UID).get());
  await assertFails(fanCtx().firestore().collection("profiles").get());
  await assertSucceeds(adminCtx().firestore().collection("profiles").get());
});

test("Only Admin can publish official music and videos", async () => {
  const now = new Date(Date.now() - 1000);
  const trackPayload = {
    title: "Barclayville Sunrise",
    artistId: "artist_bob_1",
    artistOwnerId: ARTIST_UID,
    artistName: "Kru Prince",
    genre: "Afrobeats",
    description: "Official single",
    priceLrd: 150,
    durationSec: 210,
    coverResKey: "kru_roots",
    previewToneHz: 262,
    featured: true,
    popular: true,
    published: true,
    playCount: 0,
    createdAt: now,
    updatedAt: now,
  };
  await assertFails(artistCtx().firestore().collection("music").doc("trk_1").set(trackPayload));
  await assertFails(fanCtx().firestore().collection("music").doc("trk_1").set(trackPayload));
  await assertSucceeds(adminCtx().firestore().collection("music").doc("trk_1").set(trackPayload));
  await assertSucceeds(
    fanCtx().firestore().collection("music").where("published", "==", true).get()
  );
  // Unfiltered music query by non-admin fails
  await assertFails(fanCtx().firestore().collection("music").get());
});

test("Manual MTN payment submission: pending only, no auto-unlock, duplicate ref blocked, admin approves", async () => {
  const now = new Date(Date.now() - 1000);
  const fanDb = fanCtx().firestore();
  const baseSub = {
    buyerId: FAN_UID,
    buyerName: "Alice",
    itemType: "MUSIC",
    itemId: "trk_1",
    itemTitle: "Barclayville Sunrise",
    artistId: "artist_bob_1",
    artistOwnerId: ARTIST_UID,
    artistName: "Kru Prince",
    amountLrd: 100,
    paymentMethod: "MTN_MOMO",
    momoRecipient: "+231 889 684 515",
    senderPhone: "+231 880 111 222",
    txReference: "MP241219_REF1",
    status: "PENDING",
    artistShareLrd: 0,
    platformShareLrd: 0,
    createdAt: now,
    updatedAt: now,
  };

  // Fan cannot self-approve
  await assertFails(
    fanDb.collection("payment_submissions").doc("sub_bad").set({ ...baseSub, status: "APPROVED" })
  );
  // Fan cannot grant themselves download entitlement
  await assertFails(
    fanDb.collection("download_entitlements").doc("ent_bad").set({
      buyerId: FAN_UID,
      purchaseId: "pur_1",
      itemType: "MUSIC",
      itemId: "trk_1",
      itemTitle: "Barclayville Sunrise",
      artistName: "Kru Prince",
      grantedByAdminId: FAN_UID,
      createdAt: now,
    })
  );

  // Valid PENDING submission + unique ref lock
  await assertSucceeds(fanDb.collection("tx_references").doc("MP241219_REF1").set({
    buyerId: FAN_UID,
    submissionId: "sub_1",
    createdAt: now,
  }));
  await assertSucceeds(fanDb.collection("payment_submissions").doc("sub_1").set(baseSub));

  // Duplicate tx reference lock fails
  await assertFails(fanDb.collection("tx_references").doc("MP241219_REF1").set({
    buyerId: FAN_UID,
    submissionId: "sub_2",
    createdAt: now,
  }));

  // Fan cannot update status to APPROVED
  await assertFails(
    fanDb.collection("payment_submissions").doc("sub_1").update({
      status: "APPROVED",
      artistShareLrd: 60,
      platformShareLrd: 40,
      updatedAt: now,
    })
  );

  // Admin approves with 60/40 split and unlocks entitlement
  const adminDb = adminCtx().firestore();
  await assertSucceeds(
    adminDb.collection("payment_submissions").doc("sub_1").update({
      status: "APPROVED",
      adminNote: "Verified",
      artistShareLrd: 60,
      platformShareLrd: 40,
      updatedAt: now,
    })
  );
  await assertSucceeds(
    adminDb.collection("purchases").doc("pur_sub_1").set({
      buyerId: FAN_UID,
      submissionId: "sub_1",
      itemType: "MUSIC",
      itemId: "trk_1",
      itemTitle: "Barclayville Sunrise",
      artistId: "artist_bob_1",
      artistOwnerId: ARTIST_UID,
      artistName: "Kru Prince",
      grossLrd: 100,
      artistShareLrd: 60,
      platformShareLrd: 40,
      createdAt: now,
    })
  );
  await assertSucceeds(
    adminDb.collection("download_entitlements").doc(`${FAN_UID}_MUSIC_trk_1`).set({
      buyerId: FAN_UID,
      purchaseId: "pur_sub_1",
      itemType: "MUSIC",
      itemId: "trk_1",
      itemTitle: "Barclayville Sunrise",
      artistName: "Kru Prince",
      grantedByAdminId: ADMIN_UID,
      createdAt: now,
    })
  );
  // Fan reads own entitlement
  await assertSucceeds(
    fanDb.collection("download_entitlements").where("buyerId", "==", FAN_UID).get()
  );
  // Other user cannot read fan's entitlement
  await assertFails(
    artistCtx().firestore().collection("download_entitlements").doc(`${FAN_UID}_MUSIC_trk_1`).get()
  );
});

test("Artist wallet cannot be self-edited; withdrawal min 500 LRD and <= balance enforced", async () => {
  const now = new Date(Date.now() - 1000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("wallets").doc(ARTIST_UID).set({
      artistOwnerId: ARTIST_UID,
      artistName: "Kru Prince",
      totalEarnedLrd: 800,
      availableBalanceLrd: 800,
      pendingWithdrawalsLrd: 0,
      withdrawnLrd: 0,
      updatedAt: now,
    });
  });

  const artistDb = artistCtx().firestore();
  // Artist cannot edit own wallet
  await assertFails(
    artistDb.collection("wallets").doc(ARTIST_UID).update({ availableBalanceLrd: 99999, updatedAt: now })
  );
  // Below 500 LRD minimum rejected
  await assertFails(
    artistDb.collection("withdrawal_requests").doc("wd_low").set({
      artistOwnerId: ARTIST_UID,
      artistName: "Kru Prince",
      amountLrd: 400,
      payoutMethod: "MTN_MOMO",
      payoutPhone: "+231 880 555 666",
      status: "PENDING",
      createdAt: now,
      updatedAt: now,
    })
  );
  // Above available balance rejected
  await assertFails(
    artistDb.collection("withdrawal_requests").doc("wd_high").set({
      artistOwnerId: ARTIST_UID,
      artistName: "Kru Prince",
      amountLrd: 1200,
      payoutMethod: "MTN_MOMO",
      payoutPhone: "+231 880 555 666",
      status: "PENDING",
      createdAt: now,
      updatedAt: now,
    })
  );
  // Valid 600 LRD withdrawal accepted
  await assertSucceeds(
    artistDb.collection("withdrawal_requests").doc("wd_ok").set({
      artistOwnerId: ARTIST_UID,
      artistName: "Kru Prince",
      amountLrd: 600,
      payoutMethod: "MTN_MOMO",
      payoutPhone: "+231 880 555 666",
      status: "PENDING",
      createdAt: now,
      updatedAt: now,
    })
  );
});
