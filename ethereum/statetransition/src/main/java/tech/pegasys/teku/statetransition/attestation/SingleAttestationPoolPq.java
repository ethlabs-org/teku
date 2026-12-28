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

package tech.pegasys.teku.statetransition.attestation;

import it.unimi.dsi.fastutil.ints.Int2ByteMap;
import it.unimi.dsi.fastutil.ints.Int2ByteOpenHashMap;
import it.unimi.dsi.fastutil.ints.IntList;
import it.unimi.dsi.fastutil.ints.IntSet;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.tuweni.bytes.Bytes32;
import org.hyperledger.besu.plugin.services.MetricsSystem;
import tech.pegasys.teku.infrastructure.metrics.SettableGauge;
import tech.pegasys.teku.infrastructure.metrics.TekuMetricCategory;
import tech.pegasys.teku.infrastructure.ssz.SszList;
import tech.pegasys.teku.infrastructure.ssz.collections.SszBitlist;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecVersion;
import tech.pegasys.teku.spec.config.SpecConfigPq;
import tech.pegasys.teku.spec.constants.PqConstants;
import tech.pegasys.teku.spec.datastructures.attestation.ValidatableAttestation;
import tech.pegasys.teku.spec.datastructures.operations.Attestation;
import tech.pegasys.teku.spec.datastructures.operations.AttestationData;
import tech.pegasys.teku.spec.datastructures.operations.AttesterSlashing;
import tech.pegasys.teku.spec.datastructures.operations.SingleAttestation;
import tech.pegasys.teku.spec.datastructures.operations.SingleAttestationSchema;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.BeaconState;
import tech.pegasys.teku.spec.datastructures.state.beaconstate.versions.altair.BeaconStateAltair;
import tech.pegasys.teku.spec.logic.versions.pq.helpers.BeaconStateAccessorsPq;
import tech.pegasys.teku.spec.logic.versions.pq.util.AttestationUtilPq;
import tech.pegasys.teku.spec.logic.versions.pq.util.AttestationUtilPq.BlockAttestations;
import tech.pegasys.teku.spec.logic.versions.pq.util.AttestationUtilPq.SingleAttestationGrouping;
import tech.pegasys.teku.spec.schemas.SchemaDefinitionsElectra;
import tech.pegasys.teku.statetransition.cl.measurement.OrbitMeasurement;
import tech.pegasys.teku.storage.client.RecentChainData;
import tech.pegasys.teku.xmss.XmssSignature;

/**
 * The attestation pool of a PQ network (validator.md, Attestations). Attestations are not
 * aggregated on the network, so this pool keeps the verified {@code SingleAttestation}s, grouped by
 * data in order of first arrival, the first of each attester for each data, for as long as a block
 * can include them: their target is the current or the previous epoch. It never aggregates.
 *
 * <p>Each step selects the data with the greatest additional proposer reward within the remaining
 * signature limits. Only flags missing from the proposal state and earlier selections count.
 *
 * <p>The block's state records which attesters have which flags, so the pool keeps no record of
 * inclusion: a single attestation stays until its target epoch is too old, and a block on another
 * branch can include it again.
 */
public class SingleAttestationPoolPq extends AggregatingAttestationPool {
  private static final Logger LOG = LogManager.getLogger();

  private final int maximumSize;
  private final SettableGauge sizeGauge;

  /** The pooled data by root, in order of the first single attestation with each data. */
  private final Map<Bytes32, PooledData> pooledDataByRoot = new LinkedHashMap<>();

  private final NavigableMap<UInt64, Set<Bytes32>> dataRootsBySlot = new TreeMap<>();
  private int size = 0;

  public SingleAttestationPoolPq(
      final Spec spec,
      final RecentChainData recentChainData,
      final MetricsSystem metricsSystem,
      final int maximumSize) {
    super(spec, recentChainData);
    this.maximumSize = maximumSize;
    this.sizeGauge =
        SettableGauge.create(
            metricsSystem,
            TekuMetricCategory.BEACON,
            "attestation_pool_size",
            "The number of attestations available to be included in proposed blocks");
  }

  @Override
  public synchronized int getSize() {
    return size;
  }

  @Override
  public void add(final ValidatableAttestation attestation) {
    final List<PooledSingle> singles = toSingles(attestation);
    synchronized (this) {
      singles.forEach(this::addSingle);
      while (size > maximumSize && !dataRootsBySlot.isEmpty()) {
        removeSlot(dataRootsBySlot.firstKey());
      }
      sizeGauge.set(size);
    }
  }

  private List<PooledSingle> toSingles(final ValidatableAttestation attestation) {
    final Attestation unconverted = attestation.getUnconvertedAttestation();
    if (unconverted.isSingleAttestation()) {
      final SingleAttestation single = unconverted.toSingleAttestationRequired();
      if (!single.isXmssSigned()) {
        LOG.debug("Ignoring a single attestation that is not XMSS signed: {}", single);
        return List.of();
      }
      final Optional<Attestation> aggregatedForm =
          attestation.getAttestation().isSingleAttestation()
              ? Optional.empty()
              : Optional.of(attestation.getAttestation());
      return List.of(new PooledSingle(single, aggregatedForm));
    }
    return splitAttestation(attestation.getAttestation());
  }

  /**
   * An attestation of several attesters, as from a block that a re-org removed, gives back the
   * single attestation of each: its signatures follow the order of the attester indices.
   */
  private List<PooledSingle> splitAttestation(final Attestation attestation) {
    if (!attestation.requiresCommitteeBits()) {
      LOG.debug("Ignoring an attestation without committee bits: {}", attestation);
      return List.of();
    }
    final AttestationData data = attestation.getData();
    final Optional<BeaconState> maybeState = retrieveStateForAttestation(data);
    if (maybeState.isEmpty()) {
      LOG.debug("No state to split the attestation at slot {} into singles", data.getSlot());
      return List.of();
    }
    final BeaconState state = maybeState.get();
    final SszBitlist aggregationBits = attestation.getAggregationBits();
    final NavigableMap<UInt64, UInt64> committeeIndexByAttester = new TreeMap<>();
    int offset = 0;
    for (final UInt64 committeeIndex : attestation.getCommitteeIndicesRequired()) {
      final IntList committee = spec.getBeaconCommittee(state, data.getSlot(), committeeIndex);
      for (int position = 0; position < committee.size(); position++) {
        if (offset + position < aggregationBits.size()
            && aggregationBits.getBit(offset + position)) {
          committeeIndexByAttester.put(UInt64.valueOf(committee.getInt(position)), committeeIndex);
        }
      }
      offset += committee.size();
    }
    final List<XmssSignature> signatures = attestation.getXmssSignatures();
    if (offset != aggregationBits.size() || signatures.size() != committeeIndexByAttester.size()) {
      LOG.debug("Ignoring an attestation that does not match its committees: {}", attestation);
      return List.of();
    }
    final SpecVersion specVersion = spec.atSlot(data.getSlot());
    final SingleAttestationSchema schema =
        SchemaDefinitionsElectra.required(specVersion.getSchemaDefinitions())
            .getSingleAttestationSchema();
    final List<PooledSingle> singles = new ArrayList<>();
    int signatureIndex = 0;
    for (final Map.Entry<UInt64, UInt64> entry : committeeIndexByAttester.entrySet()) {
      final SingleAttestation single =
          schema.create(entry.getValue(), entry.getKey(), data, signatures.get(signatureIndex++));
      singles.add(
          new PooledSingle(
              single,
              Optional.of(
                  specVersion
                      .getAttestationUtil()
                      .convertSingleAttestationToAggregated(state, single))));
    }
    return List.copyOf(singles);
  }

  private void addSingle(final PooledSingle single) {
    final AttestationData data = single.singleAttestation().getData();
    final Bytes32 dataRoot = data.hashTreeRoot();
    final PooledData pooledData =
        pooledDataByRoot.computeIfAbsent(
            dataRoot,
            __ -> {
              dataRootsBySlot.computeIfAbsent(data.getSlot(), ___ -> new HashSet<>()).add(dataRoot);
              return new PooledData(data);
            });
    if (pooledData.singlesByAttester.putIfAbsent(
            single.singleAttestation().getValidatorIndexRequired(), single)
        == null) {
      size++;
    }
  }

  /** Drops the single attestations whose target is older than the previous epoch. */
  @Override
  public synchronized void onSlot(final UInt64 slot) {
    final UInt64 previousEpoch = spec.computeEpochAtSlot(slot).minusMinZero(1);
    final UInt64 firstIncludableSlot = spec.computeStartSlotAtEpoch(previousEpoch);
    while (!dataRootsBySlot.isEmpty()
        && dataRootsBySlot.firstKey().isLessThan(firstIncludableSlot)) {
      removeSlot(dataRootsBySlot.firstKey());
    }
    sizeGauge.set(size);
  }

  private void removeSlot(final UInt64 slot) {
    for (final Bytes32 dataRoot : dataRootsBySlot.remove(slot)) {
      final PooledData removed = pooledDataByRoot.remove(dataRoot);
      if (removed != null) {
        size -= removed.singlesByAttester.size();
      }
    }
  }

  @Override
  public SszList<Attestation> getAttestationsForBlock(
      final BeaconState stateAtBlockSlot, final AttestationForkChecker forkChecker) {
    return getAttestationsForBlock(stateAtBlockSlot, List.of());
  }

  @Override
  public SszList<Attestation> getAttestationsForBlock(
      final BeaconState stateAtBlockSlot,
      final AttestationForkChecker forkChecker,
      final SszList<AttesterSlashing> attesterSlashings) {
    return getAttestationsForBlock(stateAtBlockSlot, attesterSlashings);
  }

  /**
   * compute_block_attestations from the pooled single attestations in order of priority, within the
   * signatures that the block's {@code attesterSlashings} leave. Each single attestation is checked
   * against {@code stateAtBlockSlot}, so one from another branch is left out.
   */
  public SszList<Attestation> getAttestationsForBlock(
      final BeaconState stateAtBlockSlot, final Iterable<AttesterSlashing> attesterSlashings) {
    final OrbitMeasurement.Packing packing = OrbitMeasurement.packing(stateAtBlockSlot.getSlot());
    try {
      final SpecVersion specVersion = spec.atSlot(stateAtBlockSlot.getSlot());
      final long slashings =
          BeaconStateAccessorsPq.getAttesterSlashingSignatureCount(attesterSlashings);
      final long budget =
          SpecConfigPq.required(specVersion.getConfig()).getMaxAttestationSignaturesPerBlock()
              - slashings;
      if (budget < 0) {
        throw new IllegalArgumentException("Attester slashings exceed signature budget");
      }
      final SingleAttestationGrouping grouping =
          select(stateAtBlockSlot, packing::selectionCut, budget);
      final AttestationUtilPq util = AttestationUtilPq.required(specVersion.getAttestationUtil());
      final BlockAttestations packed =
          new BlockAttestations(
              grouping.groups().stream()
                  .map(group -> util.computeAttestationFromGroup(stateAtBlockSlot, group))
                  .toList(),
              grouping,
              slashings,
              budget);
      final SszList<Attestation> attestations =
          specVersion
              .getSchemaDefinitions()
              .getBeaconBlockBodySchema()
              .getAttestationsSchema()
              .createFromElements(packed.attestations());
      packing.completed(packed);
      return attestations;
    } catch (final RuntimeException e) {
      packing.failed();
      throw e;
    }
  }

  List<SingleAttestation> getSingleAttestationsByPriority(final BeaconState stateAtBlockSlot) {
    return select(
            stateAtBlockSlot,
            () -> {},
            SpecConfigPq.required(spec.atSlot(stateAtBlockSlot.getSlot()).getConfig())
                .getMaxAttestationSignaturesPerBlock())
        .groups()
        .stream()
        .flatMap(List::stream)
        .toList();
  }

  /**
   * The pooled single attestations that would earn a new participation flag in {@code
   * stateAtBlockSlot}, in order of priority, with {@code atSnapshot} run once the pool's lock is
   * taken, so its contents are fixed.
   */
  private synchronized List<Candidate> snapshot(
      final BeaconState stateAtBlockSlot, final Runnable atSnapshot) {
    atSnapshot.run();
    final UInt64 blockSlot = stateAtBlockSlot.getSlot();
    final SpecVersion specVersion = spec.atSlot(blockSlot);
    final BeaconStateAccessorsPq accessors =
        BeaconStateAccessorsPq.required(specVersion.beaconStateAccessors());
    final BeaconStateAltair state = BeaconStateAltair.required(stateAtBlockSlot);
    final UInt64 currentEpoch = spec.computeEpochAtSlot(blockSlot);
    final UInt64 parentSlot = accessors.getAttestationParentSlot(state);
    final Map<UInt64, IntSet> orbits = new LinkedHashMap<>();

    final List<Candidate> candidates = new ArrayList<>();
    for (final PooledData pooledData : pooledDataByRoot.values()) {
      final AttestationData data = pooledData.data;
      if (!data.getSlot().isLessThan(blockSlot)
          || spec.validateAttestation(state, data).isPresent()) {
        continue;
      }
      final UInt64 inclusionDelay = blockSlot.minus(data.getSlot());
      final byte flags;
      try {
        flags =
            toFlags(
                accessors.getAttestationParticipationFlagIndices(
                    state, data, inclusionDelay, parentSlot));
      } catch (final IllegalArgumentException e) {
        // process_attestation would fail too, as for a vote for its own slot's block whose
        // index is not zero
        LOG.debug("Leaving out attestation data {}: {}", data, e.getMessage());
        continue;
      }
      final boolean currentEpochTarget = data.getTarget().getEpoch().equals(currentEpoch);
      final SszList<?> participation =
          currentEpochTarget
              ? state.getCurrentEpochParticipation()
              : state.getPreviousEpochParticipation();
      final List<Vote> earning = new ArrayList<>();
      final UInt64 epoch = data.getTarget().getEpoch();
      final IntSet orbit = orbits.computeIfAbsent(epoch, e -> accessors.getOrbitIndices(state, e));
      for (final PooledSingle single : pooledData.singlesByAttester.values()) {
        final UInt64 attester = single.singleAttestation().getValidatorIndexRequired();
        if (attester.isLessThan(participation.size())
            && earnsNewFlag(flags, participationFlags(state, currentEpochTarget, attester))) {
          final int index = attester.intValue();
          earning.add(
              new Vote(
                  single.singleAttestation(),
                  index,
                  orbit.contains(index),
                  accessors.getAttesterBaseReward(state, index, epoch).longValue(),
                  flags & ~participationFlags(state, currentEpochTarget, attester)));
        }
      }
      if (!earning.isEmpty()) {
        candidates.add(new Candidate(currentEpochTarget, flags, earning));
      }
    }
    return candidates;
  }

  private SingleAttestationGrouping select(
      final BeaconState state, final Runnable atSnapshot, final long signatureBudget) {
    final List<Candidate> candidates = snapshot(state, atSnapshot);
    final SpecVersion specVersion = spec.atSlot(state.getSlot());
    final SpecConfigPq config = SpecConfigPq.required(specVersion.getConfig());
    final AttestationUtilPq util = AttestationUtilPq.required(specVersion.getAttestationUtil());
    long budget = signatureBudget;
    int orbitBudget = config.getMaxOrbitAttestationSignaturesPerBlock();
    // The flags each attester earns from the attestations placed before, by target epoch
    final Int2ByteMap earnedInCurrentEpoch = new Int2ByteOpenHashMap();
    final Int2ByteMap earnedInPreviousEpoch = new Int2ByteOpenHashMap();
    final List<List<SingleAttestation>> groups = new ArrayList<>();
    final Set<SingleAttestation> verified = Collections.newSetFromMap(new IdentityHashMap<>());
    long eligibleOrbit = 0;
    boolean examinedAll = true;
    while (budget > 0 && groups.size() < config.getMaxAttestationsIzar()) {
      Candidate candidate = null;
      long best = 0;
      long bestCount = 1;
      // When signatures are scarce, compare reward per signature. If data are also scarce,
      // charge each group at least one place's share of the remaining signatures.
      final int places = config.getMaxAttestationsIzar() - groups.size();
      final long minimumCost;
      if (candidates.stream().mapToLong(c -> c.votes().size()).sum() <= budget) {
        minimumCost = budget;
      } else {
        minimumCost = candidates.size() > places ? Math.ceilDiv(budget, places) : 1;
      }
      for (final Candidate group : candidates) {
        final Int2ByteMap known =
            group.currentEpochTarget() ? earnedInCurrentEpoch : earnedInPreviousEpoch;
        group.votes().sort(Comparator.comparingLong((Vote vote) -> vote.value(known)).reversed());
        long score = 0;
        long left = budget;
        int orbitLeft = orbitBudget;
        for (final Vote vote : group.votes()) {
          if (left == 0 || vote.value(known) == 0) {
            break;
          }
          if (vote.orbit() && orbitLeft == 0) {
            continue;
          }
          score += vote.value(known);
          if (vote.orbit()) {
            orbitLeft--;
          }
          left--;
        }
        final long count = Math.max(minimumCost, budget - left);
        if (score * bestCount > best * count
            || (score * bestCount == best * count && score > best)) {
          candidate = group;
          best = score;
          bestCount = count;
        }
      }
      if (candidate == null) {
        break;
      }
      final Int2ByteMap earned =
          candidate.currentEpochTarget() ? earnedInCurrentEpoch : earnedInPreviousEpoch;
      // Verify only the provisional winner's usable prefix. A branch change can lower its score.
      final List<SingleAttestation> group = new ArrayList<>();
      int usedOrbit = 0;
      boolean retry = false;
      for (var it = candidate.votes().iterator(); it.hasNext(); ) {
        final Vote vote = it.next();
        if (vote.value(earned) == 0) {
          break;
        }
        if (group.size() == budget || (vote.orbit() && usedOrbit == orbitBudget)) {
          examinedAll = false;
          continue;
        }
        if (!verified.contains(vote.single())) {
          if (!util.isValidSingleAttestationForBlock(state, vote.single())) {
            it.remove();
            retry = true;
            continue;
          }
          verified.add(vote.single());
          if (vote.orbit()) {
            eligibleOrbit++;
          }
        }
        group.add(vote.single());
        if (vote.orbit()) {
          usedOrbit++;
        }
      }
      if (retry) {
        continue;
      }
      candidates.remove(candidate);
      groups.add(group);
      budget -= group.size();
      orbitBudget -= usedOrbit;
      for (final SingleAttestation single : group) {
        final int index = single.getValidatorIndexRequired().intValue();
        earned.put(index, (byte) (earned.get(index) | candidate.flags()));
      }
    }
    final long selectedOrbit =
        (long) config.getMaxOrbitAttestationSignaturesPerBlock() - orbitBudget;
    return new SingleAttestationGrouping(
        groups,
        verified.size() - eligibleOrbit,
        eligibleOrbit,
        examinedAll && candidates.isEmpty(),
        signatureBudget - budget - selectedOrbit,
        selectedOrbit);
  }

  private static byte participationFlags(
      final BeaconStateAltair state, final boolean currentEpochTarget, final UInt64 attester) {
    return (currentEpochTarget
            ? state.getCurrentEpochParticipation()
            : state.getPreviousEpochParticipation())
        .get(attester.intValue())
        .get();
  }

  private static byte toFlags(final List<Integer> flagIndices) {
    int flags = 0;
    for (final int flagIndex : flagIndices) {
      flags |= 1 << flagIndex;
    }
    return (byte) flags;
  }

  private static boolean earnsNewFlag(final byte flags, final byte existingFlags) {
    return (flags & ~existingFlags) != 0;
  }

  /** PQ attestations are not aggregated. */
  @Override
  public Optional<Attestation> createAggregateFor(
      final Bytes32 attestationHashTreeRoot, final Optional<UInt64> committeeIndex) {
    return Optional.empty();
  }

  /** The pooled single attestations, each in the form of an attestation of one attester. */
  @Override
  public synchronized List<Attestation> getAttestations(
      final Optional<UInt64> maybeSlot, final Optional<UInt64> maybeCommitteeIndex) {
    return pooledDataByRoot.values().stream()
        .filter(pooledData -> maybeSlot.map(pooledData.data.getSlot()::equals).orElse(true))
        .flatMap(pooledData -> pooledData.singlesByAttester.values().stream())
        .filter(
            single ->
                maybeCommitteeIndex
                    .map(single.singleAttestation().getFirstCommitteeIndex()::equals)
                    .orElse(true))
        .flatMap(single -> single.aggregatedForm().stream())
        .toList();
  }

  /** The block's state records the attesters' flags; the pool keeps no record of inclusion. */
  @Override
  public void onAttestationsIncludedInBlock(
      final UInt64 slot, final Iterable<Attestation> attestations) {}

  @Override
  public void onReorg(final UInt64 commonAncestorSlot) {}

  private record PooledSingle(
      SingleAttestation singleAttestation, Optional<Attestation> aggregatedForm) {}

  private static final class PooledData {
    private final AttestationData data;

    /** The first single attestation of each attester, in order of arrival. */
    private final Map<UInt64, PooledSingle> singlesByAttester = new LinkedHashMap<>();

    private PooledData(final AttestationData data) {
      this.data = data;
    }
  }

  private record Candidate(boolean currentEpochTarget, byte flags, List<Vote> votes) {}

  private record Vote(SingleAttestation single, int index, boolean orbit, long base, int flags) {
    long value(final Int2ByteMap earned) {
      final int missing = flags & ~earned.get(index);
      long weight = 0;
      for (int i = 0; i < PqConstants.PARTICIPATION_FLAG_WEIGHTS_IZAR.size(); i++) {
        if ((missing & (1 << i)) != 0) {
          weight += PqConstants.PARTICIPATION_FLAG_WEIGHTS_IZAR.get(i).longValue();
        }
      }
      return base * weight;
    }
  }
}
