/*
 * Copyright (c) 2026 Consensys Incorporated. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package tech.pegasys.teku.spec.logic.versions.pq;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import it.unimi.dsi.fastutil.ints.IntList;
import it.unimi.dsi.fastutil.ints.IntOpenHashSet;
import it.unimi.dsi.fastutil.ints.IntSet;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.bytes.Bytes48;
import org.junit.jupiter.api.Test;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.bls.BLSSignature;
import tech.pegasys.teku.bls.BLSSignatureVerifier;
import tech.pegasys.teku.ethereum.execution.types.Eth1Address;
import tech.pegasys.teku.infrastructure.ssz.primitive.SszBytes32;
import tech.pegasys.teku.infrastructure.ssz.primitive.SszUInt64;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.teku.spec.config.SpecConfigElectra;
import tech.pegasys.teku.spec.constants.Domain;
import tech.pegasys.teku.spec.constants.WithdrawalPrefixes;
import tech.pegasys.teku.spec.datastructures.execution.versions.heze.ValidatorPqRegistrationRequest;
import tech.pegasys.teku.spec.datastructures.forkchoice.ReadOnlyForkChoiceStrategy;
import tech.pegasys.teku.spec.datastructures.interop.GenesisStateBuilder;
import tech.pegasys.teku.spec.datastructures.interop.MockStartValidatorKeyPairFactory;
import tech.pegasys.teku.spec.datastructures.operations.Attestation;
import tech.pegasys.teku.spec.datastructures.operations.AttestationData;
import tech.pegasys.teku.spec.datastructures.operations.SingleAttestation;
import tech.pegasys.teku.spec.datastructures.state.Checkpoint;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.BeaconState;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.BeaconStateCache;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.altair.BeaconStateAltair;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.heze.MutableBeaconStateHeze;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.pq.BeaconStatePq;
import tech.pegasys.teku.spec.datastructures.state.versions.electra.PendingDeposit;
import tech.pegasys.teku.spec.datastructures.state.versions.heze.ValidatorPqRegistration;
import tech.pegasys.teku.spec.datastructures.type.SszPublicKey;
import tech.pegasys.teku.spec.datastructures.type.SszSignature;
import tech.pegasys.teku.spec.logic.versions.pq.execution.ExecutionRequestsProcessorPq;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.BeaconStateAccessorsPq;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.MiscHelpersPq;
import tech.pegasys.teku.spec.logic.versions.pq.util.AttestationUtilPq;
import tech.pegasys.teku.spec.networks.Eth2Network;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsElectra;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsHeze;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsPq;
import tech.pegasys.teku.xmss.XmssConstants;
import tech.pegasys.teku.xmss.XmssPublicKey;
import tech.pegasys.teku.xmss.XmssSignature;
import tech.pegasys.teku.xmss.XmssSignatureVerifier;

/** Late registration on two branches that cross the Izar fork from one Heze ancestor. */
class LateRegistrationBranchesTest {
  private static final int VALIDATOR_COUNT = 16;
  private static final UInt64 ETH = UInt64.valueOf(1_000_000_000L);
  private static final List<BLSKeyPair> KEYS =
      new MockStartValidatorKeyPairFactory().generateKeyPairs(0, VALIDATOR_COUNT + 3);
  private static final UInt64 IZAR_EPOCH = UInt64.valueOf(2);
  // Registered on branch A, unregistered on branch B
  private static final int SPLIT = 14;
  // Unregistered on both branches
  private static final int UNREGISTERED = 15;

  private final Spec spec =
      TestSpecFactory.create(
          SpecMilestone.IZAR,
          Eth2Network.MINIMAL,
          // Votes carry fake signatures; no other check here verifies an XMSS signature
          builder ->
              builder
                  .hezeForkEpoch(UInt64.ONE)
                  .izarForkEpoch(IZAR_EPOCH)
                  .xmssSignatureVerifier(XmssSignatureVerifier.NOOP));
  private final SchemaDefinitionsHeze hezeSchemas =
      SchemaDefinitionsHeze.required(spec.forMilestone(SpecMilestone.HEZE).getSchemaDefinitions());
  private final ExecutionRequestsProcessorPq requestsProcessor =
      (ExecutionRequestsProcessorPq)
          spec.forMilestone(SpecMilestone.IZAR).getExecutionRequestsProcessor().orElseThrow();
  private final BeaconStateAccessorsPq accessors =
      BeaconStateAccessorsPq.required(spec.forMilestone(SpecMilestone.IZAR).beaconStateAccessors());
  private final UInt64 forkSlot = spec.computeStartSlotAtEpoch(IZAR_EPOCH);

  private final Bytes48 newKeyOnA = blsKey(VALIDATOR_COUNT);
  private final Bytes48 newKeyOnB = blsKey(VALIDATOR_COUNT + 1);

  // A finalized the registration of SPLIT; B rewrote it after the finalized slot
  private final BeaconState lastHezeA =
      lastHezeState(
          state -> {
            register(state, SPLIT, UInt64.ZERO);
            state.getPendingDeposits().append(leftover(newKeyOnA, 20, UInt64.valueOf(9)));
          });
  private final BeaconState lastHezeB =
      lastHezeState(
          state -> {
            register(state, SPLIT, UInt64.ZERO);
            register(state, SPLIT, UInt64.valueOf(9));
            state
                .getPendingDeposits()
                .appendAll(
                    List.of(
                        leftover(newKeyOnB, 30, UInt64.valueOf(9)),
                        leftover(newKeyOnA, 20, UInt64.valueOf(10))));
          });

  @Test
  void eachBranchResolvesKeysFromItsOwnRegistry() throws Exception {
    final BeaconStatePq a = crossFork(lastHezeA);
    final BeaconStatePq b = crossFork(lastHezeB);
    final XmssPublicKey createdOnA = legacyDepositKey(newKeyOnA);
    final XmssPublicKey createdOnB = legacyDepositKey(newKeyOnB);

    assertThat(a.getValidators().size()).isEqualTo(VALIDATOR_COUNT + 1);
    assertThat(b.getValidators().size()).isEqualTo(VALIDATOR_COUNT + 2);
    // The same new index holds different keys
    assertThat(a.getValidators().get(VALIDATOR_COUNT).getXmssPublicKey()).isEqualTo(createdOnA);
    assertThat(b.getValidators().get(VALIDATOR_COUNT).getXmssPublicKey()).isEqualTo(createdOnB);
    // Look up on one branch first, so that its answers are cached before the other branch asks
    assertThat(index(a, createdOnA)).contains(VALIDATOR_COUNT);
    assertThat(index(a, createdOnB)).isEmpty();
    assertThat(index(b, createdOnA)).contains(VALIDATOR_COUNT + 1);
    assertThat(index(b, createdOnB)).contains(VALIDATOR_COUNT);
    assertThat(index(a, xmssKey(SPLIT))).contains(SPLIT);
    assertThat(index(b, xmssKey(SPLIT))).isEmpty();
  }

  @Test
  void oneOldIndexAndTwoKeys() throws Exception {
    final BeaconStatePq a = crossFork(lastHezeA);
    final BeaconStatePq b = crossFork(lastHezeB);

    // The owner of SPLIT registers on B the key it holds on A
    final BeaconStatePq aAfter = registerLate(a, SPLIT, xmssPubkeyData(SPLIT));
    final BeaconStatePq bAfter = registerLate(b, SPLIT, xmssPubkeyData(SPLIT));
    assertThat(aAfter.getPendingDeposits()).isEmpty();
    assertThat(bAfter.getPendingDeposits()).hasSize(1);

    final BeaconStatePq bReturned = finalizeAndProcess(bAfter);
    final int newIndex = VALIDATOR_COUNT + 2;
    assertThat(bReturned.getValidators().size()).isEqualTo(newIndex + 1);
    assertThat(bReturned.getValidators().get(newIndex).getXmssPublicKey())
        .isEqualTo(xmssKey(SPLIT));
    assertThat(index(a, xmssKey(SPLIT))).contains(SPLIT);
    assertThat(index(bReturned, xmssKey(SPLIT))).contains(newIndex);
    // The old index on B keeps the derived key
    assertThat(bReturned.getValidators().get(SPLIT).getXmssPublicKey()).isEqualTo(legacyKey(SPLIT));

    // Another owner asking for the same key is refused on both branches
    assertThat(registerLate(a, UNREGISTERED, xmssPubkeyData(SPLIT)).getPendingDeposits()).isEmpty();
    assertThat(registerLate(bReturned, UNREGISTERED, xmssPubkeyData(SPLIT)).getPendingDeposits())
        .isEmpty();
    // A state of each branch loaded from disk answers the same
    assertThat(index(reload(a), xmssKey(SPLIT))).contains(SPLIT);
    assertThat(index(reload(bReturned), xmssKey(SPLIT))).contains(newIndex);
  }

  // The new validator with K exists on X before Y is upgraded or loaded; then X is asked again
  @Test
  void firstBranchKeepsItsAnswersAfterAnotherIsUpgradedOrLoaded() throws Exception {
    final BeaconStatePq x =
        finalizeAndProcess(registerLate(crossFork(lastHezeB), SPLIT, xmssPubkeyData(SPLIT)));
    final int newIndex = VALIDATOR_COUNT + 2;
    assertThat(index(x, xmssKey(SPLIT))).contains(newIndex);

    // Y with K at the old index: upgraded, upgraded again and loaded from disk
    final BeaconStatePq yOldIndex = crossFork(lastHezeA);
    final BeaconStatePq yUpgradedAgain = crossFork(lastHezeA);
    final BeaconStatePq yLoaded = reload(crossFork(reload(lastHezeA)));
    // Y with a leftover at the new validator's index
    final BeaconStatePq yLeftover =
        crossFork(
            lastHezeState(
                state ->
                    state
                        .getPendingDeposits()
                        .appendAll(
                            List.of(
                                leftover(newKeyOnA, 20, UInt64.valueOf(9)),
                                leftover(newKeyOnB, 30, UInt64.valueOf(9)),
                                leftover(blsKey(VALIDATOR_COUNT + 2), 25, UInt64.valueOf(9))))));
    for (final BeaconStatePq y : List.of(yOldIndex, yUpgradedAgain, yLoaded)) {
      assertThat(index(y, xmssKey(SPLIT))).contains(SPLIT);
    }
    assertThat(yLeftover.getValidators().get(newIndex).getXmssPublicKey())
        .isEqualTo(legacyDepositKey(blsKey(VALIDATOR_COUNT + 2)));
    assertThat(index(yLeftover, legacyDepositKey(blsKey(VALIDATOR_COUNT + 2)))).contains(newIndex);

    // X, and X loaded from disk, still have K at the new index only, and refuse it to anyone else
    for (final BeaconStatePq xAgain : List.of(x, reload(x))) {
      assertThat(xAgain.getValidators().get(newIndex).getXmssPublicKey()).isEqualTo(xmssKey(SPLIT));
      assertThat(index(xAgain, xmssKey(SPLIT))).contains(newIndex);
      assertThat(index(xAgain, legacyDepositKey(blsKey(VALIDATOR_COUNT + 2)))).isEmpty();
      final BeaconStatePq second = registerLate(xAgain, UNREGISTERED, xmssPubkeyData(SPLIT));
      assertThat(second.getPendingDeposits()).isEmpty();
      assertThat(finalizeAndProcess(second).getValidators().size()).isEqualTo(newIndex + 1);
    }
  }

  @Test
  void upgradingOneHezeStateGivesOneResult() throws Exception {
    final BeaconState upgraded = crossFork(lastHezeB);
    // Again from the same state, as for a checkpoint state of the same block
    assertThat(crossFork(lastHezeB).hashTreeRoot()).isEqualTo(upgraded.hashTreeRoot());
    // From the state loaded from disk, as after a restart
    assertThat(crossFork(reload(lastHezeB)).hashTreeRoot()).isEqualTo(upgraded.hashTreeRoot());
    // Across skipped slots, in one call and in two
    final UInt64 later = forkSlot.plus(3);
    final BeaconState direct = spec.processSlots(lastHezeB, later);
    final BeaconState stepwise = spec.processSlots(upgraded, later);
    assertThat(direct.hashTreeRoot()).isEqualTo(stepwise.hashTreeRoot());
    // From an earlier Heze slot, skipping the last Heze slots
    final BeaconState earlier = lastHezeB.updated(state -> state.setSlot(forkSlot.minus(3)));
    assertThat(spec.processSlots(earlier, forkSlot).hashTreeRoot())
        .isEqualTo(
            spec.processSlots(spec.processSlots(earlier, forkSlot.minus(1)), forkSlot)
                .hashTreeRoot());
  }

  @Test
  void statesLoadedFromDiskContinueLikeRunningOnes() throws Exception {
    final BeaconStatePq b = registerLate(crossFork(lastHezeB), SPLIT, xmssPubkeyData(SPLIT));
    final BeaconStatePq running = finalizeAndProcess(b);
    final BeaconStatePq restarted = finalizeAndProcess(reload(b));
    assertThat(restarted.hashTreeRoot()).isEqualTo(running.hashTreeRoot());
    assertThat(index(restarted, xmssKey(SPLIT))).contains(VALIDATOR_COUNT + 2);
    // Same duties, computed on the restarted state first, for every validator and the new one
    final UInt64 epoch = spec.getCurrentEpoch(restarted);
    assertThat(spec.getCommitteeAssignment(restarted, epoch, 0)).isPresent();
    for (final UInt64 dutyEpoch : List.of(epoch, epoch.plus(1))) {
      for (int index = 0; index < restarted.getValidators().size(); index++) {
        assertThat(spec.getCommitteeAssignment(restarted, dutyEpoch, index))
            .isEqualTo(spec.getCommitteeAssignment(running, dutyEpoch, index));
      }
    }
    for (UInt64 slot = spec.computeStartSlotAtEpoch(epoch);
        slot.isLessThan(spec.computeStartSlotAtEpoch(epoch.plus(1)));
        slot = slot.increment()) {
      assertThat(spec.getBeaconProposerIndex(restarted, slot))
          .isEqualTo(spec.getBeaconProposerIndex(running, slot));
    }
  }

  // Izar states never reuse committees that a Heze state computed for the same epochs
  @Test
  void committeesComeFromTheUpgradedStateNotFromHeze() throws Exception {
    final UInt64 lastHezeEpoch = IZAR_EPOCH.minus(1);
    final List<UInt64> epochs = List.of(lastHezeEpoch, IZAR_EPOCH, IZAR_EPOCH.plus(1));
    // Fill the Heze caches, which processing slots copies forward, for the upgrade epoch
    final List<IntList> hezeA = committees(lastHezeA, IZAR_EPOCH);
    final List<IntList> hezeB = committees(lastHezeB, IZAR_EPOCH);
    final List<IntList> hezeLastEpoch = committees(lastHezeA, lastHezeEpoch);
    final BeaconState loadedHezeA = reload(lastHezeA);
    assertThat(committees(loadedHezeA, IZAR_EPOCH)).isEqualTo(hezeA);

    final BeaconStatePq runningA = crossFork(lastHezeA);
    final BeaconStatePq runningB = crossFork(lastHezeB);
    final BeaconStatePq regeneratedA = crossFork(loadedHezeA);
    final BeaconStatePq loadedA = reload(crossFork(reload(lastHezeA)));

    for (final BeaconStatePq izar : List.of(runningA, runningB, regeneratedA, loadedA)) {
      // A state of the same content without caches computes them afresh
      final BeaconStatePq fresh = reload(izar);
      for (final UInt64 epoch : epochs) {
        assertThat(committees(izar, epoch)).isEqualTo(committees(fresh, epoch));
      }
      assertThat(spec.getSeed(izar, IZAR_EPOCH, Domain.BEACON_ATTESTER))
          .isEqualTo(spec.getSeed(lastHezeA, IZAR_EPOCH, Domain.BEACON_ATTESTER));
      // The usual dependent block of the upgrade epoch's committees, the last before epoch I - 1
      final UInt64 dependentSlot = spec.computeStartSlotAtEpoch(lastHezeEpoch).minus(1);
      assertThat(spec.getBlockRootAtSlot(izar, dependentSlot))
          .isEqualTo(spec.getBlockRootAtSlot(runningA, dependentSlot));
      creditsVotesOfTheUpgradeEpochToItsCommittees(izar, committees(fresh, IZAR_EPOCH));
    }
    // The committees differ from Heze's and between the branches, so a reused one would show
    assertThat(committees(runningA, IZAR_EPOCH)).isNotEqualTo(hezeA);
    assertThat(committees(runningB, IZAR_EPOCH)).isNotEqualTo(hezeB);
    assertThat(committees(runningA, IZAR_EPOCH)).isNotEqualTo(committees(runningB, IZAR_EPOCH));
    assertThat(committees(runningA, lastHezeEpoch)).isNotEqualTo(hezeLastEpoch);
  }

  /** Includes a vote of each member of {@code expected} in a block at the next epoch's start. */
  private void creditsVotesOfTheUpgradeEpochToItsCommittees(
      final BeaconStatePq upgraded, final List<IntList> expected) throws Exception {
    final BeaconState second =
        spec.processSlots(upgraded, spec.computeStartSlotAtEpoch(IZAR_EPOCH.plus(1)));
    final Checkpoint target = new Checkpoint(IZAR_EPOCH, spec.getBlockRootAtSlot(second, forkSlot));
    final int committeesPerSlot =
        spec.getCommitteeCountPerSlot(reload(upgraded), IZAR_EPOCH).intValue();
    final List<SingleAttestation> votes = new ArrayList<>();
    final IntSet attesters = new IntOpenHashSet();
    for (int position = 0; position < expected.size(); position++) {
      // committees() lists them slot by slot
      final UInt64 slot = forkSlot.plus(position / committeesPerSlot);
      final UInt64 committeeIndex = UInt64.valueOf(position % committeesPerSlot);
      final AttestationData data =
          new AttestationData(
              slot, UInt64.ZERO, target.getRoot(), second.getPreviousJustifiedCheckpoint(), target);
      for (final int attester : expected.get(position)) {
        attesters.add(attester);
        votes.add(
            SchemaDefinitionsElectra.required(
                    spec.forMilestone(SpecMilestone.IZAR).getSchemaDefinitions())
                .getSingleAttestationSchema()
                .create(committeeIndex, UInt64.valueOf(attester), data, fakeSignature(attester)));
      }
    }
    assertThat(attesters).isNotEmpty();
    final List<Attestation> attestations =
        ((AttestationUtilPq) spec.forMilestone(SpecMilestone.IZAR).getAttestationUtil())
            .computeBlockAttestations(second, votes, List.of());
    final BeaconState included =
        second.updated(
            mutable ->
                spec.getBlockProcessor(second.getSlot())
                    .processAttestations(
                        mutable,
                        spec.forMilestone(SpecMilestone.IZAR)
                            .getSchemaDefinitions()
                            .getBeaconBlockBodySchema()
                            .getAttestationsSchema()
                            .createFromElements(attestations),
                        BLSSignatureVerifier.SIMPLE));
    final BeaconStateAltair participation = BeaconStateAltair.required(included);
    for (int index = 0; index < included.getValidators().size(); index++) {
      assertThat(participation.getPreviousEpochParticipation().get(index).get() != 0)
          .describedAs("validator %s credited", index)
          .isEqualTo(attesters.contains(index));
    }
  }

  private List<IntList> committees(final BeaconState state, final UInt64 epoch) {
    final List<IntList> committees = new ArrayList<>();
    final UInt64 count = spec.getCommitteeCountPerSlot(state, epoch);
    for (UInt64 slot = spec.computeStartSlotAtEpoch(epoch);
        slot.isLessThan(spec.computeStartSlotAtEpoch(epoch.plus(1)));
        slot = slot.increment()) {
      for (UInt64 index = UInt64.ZERO; index.isLessThan(count); index = index.increment()) {
        committees.add(spec.getBeaconCommittee(state, slot, index));
      }
    }
    return committees;
  }

  /** A signature distinct for each validator; the spec here verifies no XMSS signature. */
  private static XmssSignature fakeSignature(final int validator) {
    final byte[] bytes = new byte[XmssConstants.SIGNATURE_SIZE];
    Arrays.fill(bytes, (byte) (validator + 1));
    return XmssSignature.fromBytes(Bytes.wrap(bytes));
  }

  // Exits in the first Izar epoch use Izar's total active balance, also after a restart
  @Test
  void exitChurnUsesIzarsTotalActiveBalance() throws Exception {
    final UInt64 balance = ETH.times(240);
    final BeaconState lastHeze =
        lastHezeState(
            state -> {
              register(state, SPLIT, UInt64.ZERO);
              for (int index = 0; index < VALIDATOR_COUNT; index++) {
                state.getBalances().setElement(index, balance);
                state
                    .getValidators()
                    .set(index, state.getValidators().get(index).withEffectiveBalance(balance));
              }
            });
    final UInt64 hezeTotal = spec.getTotalActiveBalance(lastHeze);
    final BeaconStatePq crossed = crossFork(lastHeze);
    final BeaconStatePq loaded = reload(crossed);
    final UInt64 izarTotal = spec.getTotalActiveBalance(reload(crossed));
    assertThat(izarTotal).isLessThan(hezeTotal);
    assertThat(accessors.getActivationExitChurnLimit(loaded))
        .isGreaterThan(
            SpecConfigElectra.required(spec.getSpecConfig(IZAR_EPOCH))
                .getMinPerEpochChurnLimitElectra());
    assertThat(crossed.getValidators().get(UNREGISTERED).getExitEpoch()).isEqualTo(IZAR_EPOCH);

    final List<Integer> exiting = List.of(0, 1, 2, UNREGISTERED);
    final BeaconState afterCrossed = exit(crossed, exiting);
    final BeaconState afterLoaded = exit(loaded, exiting);
    assertThat(exitEpochs(afterLoaded, exiting)).isEqualTo(exitEpochs(afterCrossed, exiting));
    assertThat(afterLoaded.hashTreeRoot()).isEqualTo(afterCrossed.hashTreeRoot());
    // The exits span several epochs of churn
    assertThat(afterCrossed.getValidators().get(2).getExitEpoch())
        .isGreaterThan(afterCrossed.getValidators().get(0).getExitEpoch());

    // A state that kept Heze's total gives other exit epochs
    final BeaconStatePq stale = reload(crossed);
    BeaconStateCache.getTransitionCaches(stale)
        .getTotalActiveBalance()
        .invalidateWithNewValue(IZAR_EPOCH, hezeTotal);
    assertThat(exitEpochs(exit(stale, exiting), exiting))
        .isNotEqualTo(exitEpochs(afterCrossed, exiting));
  }

  private BeaconState exit(final BeaconState state, final List<Integer> validators) {
    return state.updated(
        mutable -> {
          for (final int index : validators) {
            spec.forMilestone(SpecMilestone.IZAR)
                .beaconStateMutators()
                .initiateValidatorExit(mutable, index, () -> null);
          }
        });
  }

  private List<UInt64> exitEpochs(final BeaconState state, final List<Integer> validators) {
    return validators.stream()
        .map(index -> state.getValidators().get(index).getExitEpoch())
        .toList();
  }

  // With a Heze justified checkpoint, only the core's Izar votes count: B wins over A
  @Test
  void forkChoiceWeighsTheCoreAndRefusesVotesBeforeTheUpgrade() throws Exception {
    final Bytes32 justifiedRoot = Bytes32.repeat((byte) 0x11);
    final Checkpoint justified = new Checkpoint(IZAR_EPOCH.minus(1), justifiedRoot);
    // The store's justified state: the block's state processed to the advanced checkpoint
    final Checkpoint advanced = spec.getCheckpointStateCheckpoint(justified, IZAR_EPOCH);
    assertThat(advanced).isEqualTo(new Checkpoint(IZAR_EPOCH, justifiedRoot));
    final BeaconState justifiedState =
        spec.processSlots(lastHezeB, spec.computeStartSlotAtEpoch(advanced.getEpoch()));
    final List<UInt64> core = forkChoiceBalances(justifiedState);
    final List<UInt64> heze = forkChoiceBalances(lastHezeB);
    final List<Integer> outsideCore = new ArrayList<>();
    final List<Integer> inCore = new ArrayList<>();
    for (int index = 0; index < heze.size(); index++) {
      if (core.get(index).isGreaterThan(UInt64.ZERO)) {
        inCore.add(index);
      } else if (heze.get(index).isGreaterThan(UInt64.ZERO)) {
        outsideCore.add(index);
      }
    }
    assertThat(outsideCore).hasSizeGreaterThanOrEqualTo(2);
    assertThat(inCore).hasSizeGreaterThanOrEqualTo(3);

    final Bytes32 headA = Bytes32.repeat((byte) 0x0a);
    final Bytes32 headB = Bytes32.repeat((byte) 0x0b);
    final ReadOnlyForkChoiceStrategy strategy = mock(ReadOnlyForkChoiceStrategy.class);
    when(strategy.contains(justifiedRoot)).thenReturn(true);
    when(strategy.blockSlot(any())).thenReturn(Optional.of(forkSlot.minus(2)));
    when(strategy.getAncestor(any(), any())).thenReturn(Optional.of(justifiedRoot));
    final AttestationData izarVoteA = vote(forkSlot, headA, IZAR_EPOCH, justifiedRoot);
    final AttestationData izarVoteB = vote(forkSlot, headB, IZAR_EPOCH, justifiedRoot);
    final AttestationData hezeVoteA =
        vote(forkSlot.minus(1), headA, IZAR_EPOCH.minus(1), justifiedRoot);
    final Map<Integer, AttestationData> votesA =
        Map.of(
            outsideCore.get(0), izarVoteA,
            outsideCore.get(1), izarVoteA,
            inCore.get(1), hezeVoteA,
            inCore.get(2), hezeVoteA);
    final Map<Integer, AttestationData> votesB = Map.of(inCore.get(0), izarVoteB);

    // The core's Izar votes pick B
    assertThat(weight(core, votesA, strategy)).isLessThan(weight(core, votesB, strategy));
    // With Heze's balances, A
    assertThat(weight(heze, votesA, strategy)).isGreaterThan(weight(heze, votesB, strategy));
    // Counting the Heze votes, A
    assertThat(sum(core, votesA.keySet())).isGreaterThan(sum(core, votesB.keySet()));
  }

  /** The balances ForkChoice weighs latest messages with, as it computes them. */
  private List<UInt64> forkChoiceBalances(final BeaconState justifiedState) {
    return spec.getBeaconStateUtil(justifiedState.getSlot())
        .getEffectiveActiveUnslashedBalances(justifiedState);
  }

  /** The weight of the votes fork choice takes in the first Izar epoch. */
  private UInt64 weight(
      final List<UInt64> balances,
      final Map<Integer, AttestationData> votes,
      final ReadOnlyForkChoiceStrategy strategy) {
    return sum(
        balances,
        votes.entrySet().stream()
            .filter(
                vote ->
                    spec.atSlot(vote.getValue().getSlot())
                        .getForkChoiceUtil()
                        .validateOnAttestation(strategy, IZAR_EPOCH, vote.getValue())
                        .isSuccessful())
            .map(Map.Entry::getKey)
            .toList());
  }

  private static UInt64 sum(final List<UInt64> balances, final Collection<Integer> voters) {
    return voters.stream().map(balances::get).reduce(UInt64.ZERO, UInt64::plus);
  }

  private AttestationData vote(
      final UInt64 slot, final Bytes32 head, final UInt64 targetEpoch, final Bytes32 targetRoot) {
    return new AttestationData(
        slot,
        UInt64.ZERO,
        head,
        new Checkpoint(UInt64.ZERO, Bytes32.ZERO),
        new Checkpoint(targetEpoch, targetRoot));
  }

  private BeaconStatePq crossFork(final BeaconState lastHeze) throws Exception {
    return BeaconStatePq.required(spec.processSlots(lastHeze, forkSlot));
  }

  /** Finalizes the epoch after the state's own and crosses the end of that epoch. */
  private BeaconStatePq finalizeAndProcess(final BeaconStatePq state) throws Exception {
    final UInt64 epoch = spec.computeEpochAtSlot(state.getSlot()).plus(1);
    final BeaconState finalized =
        state.updated(
            mutable -> mutable.setFinalizedCheckpoint(new Checkpoint(epoch, Bytes32.ZERO)));
    return BeaconStatePq.required(
        spec.processSlots(finalized, spec.computeStartSlotAtEpoch(epoch.plus(1))));
  }

  private BeaconStatePq registerLate(
      final BeaconStatePq state, final int validator, final Bytes pqData) {
    final ValidatorPqRegistrationRequest request =
        SchemaDefinitionsPq.required(spec.forMilestone(SpecMilestone.IZAR).getSchemaDefinitions())
            .getValidatorPqRegistrationRequestSchema()
            .create(executionAddress(validator), KEYS.get(validator).getPublicKey(), pqData, 32);
    return BeaconStatePq.required(
        state.updated(
            mutable ->
                requestsProcessor.processValidatorPqRegistrationRequests(
                    mutable, List.of(request))));
  }

  private BeaconState lastHezeState(final Consumer<MutableBeaconStateHeze> branch) {
    final GenesisStateBuilder genesis = new GenesisStateBuilder().spec(spec).signDeposits(true);
    for (int index = 0; index < VALIDATOR_COUNT; index++) {
      genesis.addValidator(KEYS.get(index), compoundingCredentials(index));
    }
    final BeaconState heze =
        spec.forMilestone(SpecMilestone.HEZE)
            .getStateUpgrade()
            .orElseThrow()
            .upgrade(
                genesis
                    .build()
                    .updated(state -> state.setSlot(spec.computeStartSlotAtEpoch(UInt64.ONE))));
    return heze.updated(
        state -> {
          state.setSlot(forkSlot.minus(1));
          final MutableBeaconStateHeze hezeState = MutableBeaconStateHeze.required(state);
          for (int index = 0; index < SPLIT; index++) {
            register(hezeState, index, UInt64.ZERO);
          }
          // Above 32 ETH, so that the penalties of the last Heze epoch leave enough to return
          hezeState.getBalances().setElement(SPLIT, ETH.times(33));
          hezeState.getBalances().setElement(UNREGISTERED, ETH.times(33));
          branch.accept(hezeState);
        });
  }

  private BeaconState reload(final BeaconState state) {
    return spec.deserializeBeaconState(state.sszSerialize());
  }

  private BeaconStatePq reload(final BeaconStatePq state) {
    return BeaconStatePq.required(reload((BeaconState) state));
  }

  private Optional<Integer> index(final BeaconState state, final XmssPublicKey key) {
    return accessors.getValidatorIndex(state, key);
  }

  private void register(final MutableBeaconStateHeze state, final int index, final UInt64 slot) {
    // A rewrite replaces the registration in place, as the Heze handler does
    for (int i = 0; i < state.getValidatorPqRegistrations().size(); i++) {
      if (state.getValidatorPqRegistrations().get(i).getValidatorIndex().intValue() == index) {
        state.getValidatorPqRegistrations().set(i, registration(index, slot));
        return;
      }
    }
    state.getValidatorPqRegistrations().append(registration(index, slot));
  }

  private ValidatorPqRegistration registration(final int index, final UInt64 slot) {
    return hezeSchemas
        .getValidatorPqRegistrationSchema()
        .create(UInt64.valueOf(index), pqData(index), UInt64.valueOf(index), 0, slot);
  }

  private PendingDeposit leftover(final Bytes48 pubkey, final int eth, final UInt64 slot) {
    return hezeSchemas
        .getPendingDepositSchema()
        .create(
            new SszPublicKey(pubkey),
            SszBytes32.of(compoundingCredentials(0)),
            SszUInt64.of(ETH.times(eth)),
            new SszSignature(BLSSignature.empty()),
            SszUInt64.of(slot));
  }

  private static Bytes48 blsKey(final int index) {
    return KEYS.get(index).getPublicKey().toBytesCompressed();
  }

  private static XmssPublicKey legacyDepositKey(final Bytes48 pubkey) {
    return MiscHelpersPq.computeLegacyDepositPubkey(pubkey, compoundingCredentials(0));
  }

  private static XmssPublicKey legacyKey(final int index) {
    return MiscHelpersPq.computeLegacyXmssPubkey(blsKey(index));
  }

  private static Bytes pqData(final int index) {
    final byte[] bytes = new byte[80];
    Arrays.fill(bytes, (byte) (index + 1));
    return Bytes.wrap(bytes);
  }

  private static Bytes xmssPubkeyData(final int index) {
    return pqData(index);
  }

  private static XmssPublicKey xmssKey(final int index) {
    return XmssPublicKey.fromBytes(pqData(index).slice(0, 40));
  }

  private static Eth1Address executionAddress(final int index) {
    return Eth1Address.fromBytes(Bytes.concatenate(Bytes.wrap(new byte[19]), Bytes.of(index + 1)));
  }

  private static Bytes32 compoundingCredentials(final int index) {
    return Bytes32.wrap(
        Bytes.concatenate(
            WithdrawalPrefixes.COMPOUNDING_WITHDRAWAL_PREFIX,
            Bytes.wrap(new byte[11]),
            executionAddress(index).getWrappedBytes()));
  }
}
