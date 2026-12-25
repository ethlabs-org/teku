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

package tech.pegasys.teku.spec.logic.versions.pq.statetransition.epoch;

import static org.assertj.core.api.Assertions.assertThat;
import static tech.pegasys.teku.spec.config.SpecConfig.FAR_FUTURE_EPOCH;
import static tech.pegasys.teku.spec.constants.PqConstants.XMSS_DEPOSIT_PREFIX;

import java.nio.ByteOrder;
import java.util.stream.IntStream;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.bytes.Bytes48;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecMilestone;
import tech.pegasys.teku.spec.TestSpecFactory;
import tech.pegasys.teku.spec.config.SpecConfigPq;
import tech.pegasys.teku.spec.constants.WithdrawalPrefixes;
import tech.pegasys.teku.spec.datastructures.state.Checkpoint;
import tech.pegasys.teku.spec.datastructures.state.Validator;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.BeaconState;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.pq.BeaconStatePq;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.pq.MutableBeaconStatePq;
import tech.pegasys.teku.spec.datastructures.state.versions.electra.PendingDeposit;
import tech.pegasys.teku.spec.logic.common.statetransition.epoch.EpochProcessor;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.BeaconStateMutatorsPq;
import tech.pegasys.teku.spec.util.pq.PqTestGenesis;
import tech.pegasys.teku.xmss.XmssPublicKey;

/** The queue of late registrations after Izar. */
class PendingDepositsPqTest {
  private static final long ETH = 1_000_000_000L;
  private static final int VALIDATOR_COUNT = 64;
  private static final Spec SPEC = TestSpecFactory.createMinimalPq();
  private static BeaconStatePq genesis;

  private final SpecConfigPq config =
      SpecConfigPq.required(SPEC.forMilestone(SpecMilestone.IZAR).getConfig());
  private final EpochProcessor epochProcessor =
      SPEC.forMilestone(SpecMilestone.IZAR).getEpochProcessor();
  private final BeaconStateMutatorsPq mutators =
      BeaconStateMutatorsPq.required(SPEC.forMilestone(SpecMilestone.IZAR).beaconStateMutators());
  private final int limit = config.getMaxPendingDepositsPerEpochIzar();

  @BeforeAll
  static void createGenesis() {
    genesis = BeaconStatePq.required(PqTestGenesis.createGenesisState(SPEC, VALIDATOR_COUNT));
  }

  @Test
  void appliesFinalizedEntriesInOrderUpToTheLimit() {
    final BeaconStatePq queued = queue(limit + 1, UInt64.ZERO, UInt64.ONE);

    final BeaconStatePq first = processPendingDeposits(queued);
    assertThat(first.getValidators().size()).isEqualTo(VALIDATOR_COUNT + limit);
    assertThat(first.getPendingDeposits()).hasSize(1);
    IntStream.range(0, limit)
        .forEach(
            i ->
                assertThat(first.getValidators().get(VALIDATOR_COUNT + i).getXmssPublicKey())
                    .isEqualTo(key(i)));
    // No churn is consumed or carried
    assertThat(first.getDepositBalanceToConsume()).isEqualTo(UInt64.ZERO);

    final BeaconStatePq second = processPendingDeposits(first);
    assertThat(second.getValidators().size()).isEqualTo(VALIDATOR_COUNT + limit + 1);
    assertThat(second.getValidators().get(VALIDATOR_COUNT + limit).getXmssPublicKey())
        .isEqualTo(key(limit));
    assertThat(second.getPendingDeposits()).isEmpty();
  }

  @Test
  void theFirstUnfinalizedEntryStopsTheLoop() {
    final UInt64 finalizedSlot = SPEC.computeStartSlotAtEpoch(UInt64.ONE);
    final BeaconStatePq queued =
        BeaconStatePq.required(
            finalize(genesis, UInt64.ONE)
                .updated(
                    state -> {
                      final MutableBeaconStatePq pq = MutableBeaconStatePq.required(state);
                      pq.getPendingDeposits().append(deposit(0, finalizedSlot));
                      pq.getPendingDeposits().append(deposit(1, finalizedSlot.plus(1)));
                      pq.getPendingDeposits().append(deposit(2, finalizedSlot));
                    }));

    final BeaconStatePq post = processPendingDeposits(queued);
    assertThat(post.getValidators().size()).isEqualTo(VALIDATOR_COUNT + 1);
    assertThat(post.getPendingDeposits().stream().map(PendingDeposit::getPublicKeyBytes))
        .containsExactly(prefixed(key(1)), prefixed(key(2)));
  }

  @Test
  void nobodyReturnsUntilFinalityDoes() {
    // Entries from the epoch after the finalized one pile up during a stall
    final BeaconStatePq stalled = queue(limit + 1, UInt64.ONE, UInt64.ZERO);
    for (int epoch = 0; epoch < 3; epoch++) {
      assertThat(processPendingDeposits(stalled).getValidators().size()).isEqualTo(VALIDATOR_COUNT);
    }

    final BeaconStatePq finalized = BeaconStatePq.required(finalize(stalled, UInt64.valueOf(2)));
    final BeaconStatePq first = processPendingDeposits(finalized);
    assertThat(first.getValidators().size()).isEqualTo(VALIDATOR_COUNT + limit);
    final BeaconStatePq second = processPendingDeposits(first);
    assertThat(second.getValidators().size()).isEqualTo(VALIDATOR_COUNT + limit + 1);
    assertThat(second.getValidators().get(VALIDATOR_COUNT + limit).getXmssPublicKey())
        .isEqualTo(key(limit));
  }

  @Test
  void theNewValidatorTakesTheRegisteredKeyAddressAndThreshold() {
    final BeaconStatePq post = processPendingDeposits(queue(1, UInt64.ZERO, UInt64.ONE));
    final Validator created = post.getValidators().get(VALIDATOR_COUNT);
    assertThat(created.getXmssPublicKey()).isEqualTo(key(0));
    assertThat(created.getVrfRoot()).isEqualTo(vrfRoot(0));
    assertThat(created.getExecutionAddress().getWrappedBytes()).isEqualTo(address());
    assertThat(created.getMaxEffectiveBalance()).isEqualTo(UInt64.valueOf(40 * ETH));
    assertThat(created.getEffectiveBalance()).isEqualTo(UInt64.valueOf(40 * ETH));
    assertThat(created.getActivationEligibilityEpoch()).isEqualTo(FAR_FUTURE_EPOCH);
    assertThat(created.getExitEpoch()).isEqualTo(FAR_FUTURE_EPOCH);
    assertThat(post.getBalances().getElement(VALIDATOR_COUNT)).isEqualTo(UInt64.valueOf(41 * ETH));
    assertThat(post.getInactivityScores().size()).isEqualTo(VALIDATOR_COUNT + 1);
    assertThat(post.getCurrentEpochParticipation().size()).isEqualTo(VALIDATOR_COUNT + 1);
  }

  @Test
  void aThresholdAboveTheMaximumEndsAtTheMaximum() {
    final BeaconStatePq queued =
        BeaconStatePq.required(
            finalize(genesis, UInt64.ONE)
                .updated(
                    state ->
                        MutableBeaconStatePq.required(state)
                            .getPendingDeposits()
                            .append(deposit(0, UInt64.ZERO, 9000, 9000))));
    final Validator created = processPendingDeposits(queued).getValidators().get(VALIDATOR_COUNT);
    assertThat(created.getMaxEffectiveBalance()).isEqualTo(config.getMaxEffectiveBalanceIzar());
    assertThat(created.getEffectiveBalance()).isEqualTo(config.getMaxEffectiveBalanceIzar());
  }

  private BeaconStatePq queue(final int count, final UInt64 depositEpoch, final UInt64 finalized) {
    final UInt64 slot = SPEC.computeStartSlotAtEpoch(depositEpoch);
    return BeaconStatePq.required(
        finalize(genesis, finalized)
            .updated(
                state -> {
                  for (int i = 0; i < count; i++) {
                    MutableBeaconStatePq.required(state)
                        .getPendingDeposits()
                        .append(deposit(i, slot));
                  }
                }));
  }

  private BeaconStatePq processPendingDeposits(final BeaconStatePq state) {
    return BeaconStatePq.required(state.updated(epochProcessor::processPendingDeposits));
  }

  private static BeaconState finalize(final BeaconState state, final UInt64 epoch) {
    return state.updated(
        mutable -> mutable.setFinalizedCheckpoint(new Checkpoint(epoch, Bytes32.ZERO)));
  }

  private PendingDeposit deposit(final int index, final UInt64 slot) {
    return deposit(index, slot, 40, 41);
  }

  private PendingDeposit deposit(
      final int index, final UInt64 slot, final int threshold, final long eth) {
    return mutators.createPendingDeposit(
        prefixed(key(index)),
        Bytes32.wrap(
            Bytes.concatenate(
                WithdrawalPrefixes.COMPOUNDING_WITHDRAWAL_PREFIX,
                Bytes.ofUnsignedShort(threshold, ByteOrder.LITTLE_ENDIAN),
                Bytes.wrap(new byte[9]),
                address())),
        UInt64.valueOf(eth * ETH),
        Bytes.concatenate(vrfRoot(index), Bytes.wrap(new byte[56])),
        slot);
  }

  private static XmssPublicKey key(final int index) {
    return XmssPublicKey.fromBytes(
        Bytes.concatenate(Bytes.ofUnsignedInt(index + 1), Bytes.repeat((byte) 0x77, 36)));
  }

  private static Bytes vrfRoot(final int index) {
    return Bytes.concatenate(Bytes.ofUnsignedInt(index + 1), Bytes.repeat((byte) 0x55, 36));
  }

  private static Bytes address() {
    return Bytes.repeat((byte) 0x0a, 20);
  }

  private static Bytes48 prefixed(final XmssPublicKey key) {
    return Bytes48.wrap(Bytes.concatenate(XMSS_DEPOSIT_PREFIX, key.toBytes()));
  }
}
