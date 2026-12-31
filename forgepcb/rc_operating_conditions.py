"""Machine-readable missing operating conditions for the retained RC selector.

This is a private projection of results the stage selector just admitted, not
an input adapter for claimed measurements. It never consumes an external
report, simulates a circuit, or upgrades saved labels/model inputs to a
physical stimulus, impedance, probe or captured response.
"""
from copy import deepcopy

_STAGES=('EARLY_RESTORE','PHYSICAL_PRE_SPLIT','POST_SAVED')
_CONTEXT=('project','board','schematic','page','pcb')
_CATEGORIES={
    'excitation': ('ACTUAL_EXCITATION_UNAVAILABLE', ('waveform','amplitude_unit_and_value','time_or_frequency_window','measured_input_stimulus')),
    'source_impedance': ('ACTUAL_SOURCE_IMPEDANCE_UNAVAILABLE', ('source_impedance_ohm','applicable_frequency_or_time_range','source_identity')),
    'load': ('ACTUAL_LOAD_IMPEDANCE_UNAVAILABLE', ('connected_load_identity','input_impedance','operating_state_and_range')),
    'nodes': ('ACTUAL_MEASUREMENT_NODE_BINDING_UNAVAILABLE', ('drive_node','measured_node','reference_return','same_acquisition_probe_binding')),
    'sampling': ('ACTUAL_RESPONSE_SAMPLES_UNAVAILABLE', ('raw_ac_or_step_samples','axis_and_channel_units','independent_acquisition_window','sample_source_digest','observed_input_and_output_channels')),
}
_MODEL_MISSING={
    'excitation':'MODEL_EXCITATION_NOT_SUPPLIED',
    'source_impedance':'MODEL_SOURCE_IMPEDANCE_NOT_SUPPLIED',
    'load':'MODEL_TERMINATION_NOT_VERIFIED',
    'nodes':'MODEL_TO_MEASURED_NODE_BINDING_NOT_SUPPLIED',
    'sampling':'MODEL_CAPTURE_WINDOW_NOT_SUPPLIED',
}
_SAVED_MISSING={
    'excitation':'SAVED_STIMULUS_ROLE_NOT_ADMITTED',
    'source_impedance':'NO_SAVED_SOURCE_IMPEDANCE_EVIDENCE',
    'load':'SAVED_INPUT_ROLE_NOT_ADMITTED',
    'nodes':'SAVED_ENDPOINTS_NOT_ADMITTED_FOR_THIS_STAGE',
    'sampling':'NO_SAVED_ACQUISITION_EVIDENCE',
}


def _missing(reason, **detail):
    return dict(status='MISSING_EVIDENCE',reason=reason,**detail)


def _reference(reason, value):
    return dict(status='REFERENCE_ONLY',reason=reason,source_kind='SAVED_DECLARATION',value=value)


def _context(row, stage):
    if stage=='PHYSICAL_PRE_SPLIT':
        value=row.get('verified_context') if row['status']=='REJECTED_BILATERAL_VALUE_SPLIT' else None
    else:
        value=row.get('identity') if row['status']=='REFERENCE_ONLY' else None
    if type(value) is not dict or any(type(value.get(k)) is not str or not value[k] for k in _CONTEXT):
        return None
    return {k:value[k] for k in _CONTEXT}


def _retained_provenance(row, context):
    if context is None:
        return dict(status='UNVERIFIED',reason=row.get('reason','STAGE_CONTEXT_NOT_ADMITTED'))
    return dict(status='REFERENCE_ONLY',source_kind='OWNER_HELD_SAVED_WINDOWS',context=context,
                saved_snapshot_sha256=row['saved_snapshot_sha256'],owner_receipt_sha256=row['owner_receipt_sha256'],
                owner_stream_sha256=row['owner_stream_sha256'],
                windows=[dict(session=w['session'],projected_journal_sha256=w['projected_journal_sha256'],
                              retained_role_names=sorted(w['original_roles'])) for w in row['windows']])


def _iter_reference_legs(row):
    for ref,leg in row['saved_reference_legs'].items():
        # The existing selector already checks the same named contact on both sides.
        yield dict(ref=ref,uid=leg['uid'],pin=leg['pin'],saved_net=leg['schematic']['net'],
                   schematic_wire_line=leg['schematic']['wire_line'],
                   pcb_pad_net_line=leg['pcb']['pad_net_line'])


def _stage_conditions(row, stage):
    context=_context(row,stage)
    result=dict(stage=stage,stage_status=row['status'],provenance=_retained_provenance(row,context),
                model_inputs=dict(status='MISSING_EVIDENCE',source_kind='MODEL_PARAMETER',source_impedance_ohm=None,termination=None,
                                  actual_capture_window=None,ideal_assumptions_adopted=False),categories={})
    for label,(reason,required) in _CATEGORIES.items():
        result['categories'][label]=dict(saved_declaration=_missing(_SAVED_MISSING[label],source_kind='SAVED_DECLARATION',value=None),
            model_parameter=_missing(_MODEL_MISSING[label],source_kind='MODEL_PARAMETER',value=None),
            measurement=_missing(reason,required=list(required),source_kind='ACTUAL_MEASUREMENT',source=None))
    # A rejected physical PRE proves only same-project context and bilateral
    # literal disagreement. It cannot borrow endpoints or nominal values from edges.
    if stage=='PHYSICAL_PRE_SPLIT':
        if row['status']=='REJECTED_BILATERAL_VALUE_SPLIT':
            result['saved_declaration']=dict(status='REJECTED_BILATERAL_VALUE_SPLIT',source_kind='SAVED_DECLARATION',
                observed_side_literals=deepcopy(row['observed_side_literals']))
            result['model_inputs']['reason']='BILATERAL_NOMINAL_DISAGREEMENT'
        else:
            result['model_inputs']['reason']='MIDDLE_STAGE_EVIDENCE_INCOMPLETE'
        return result
    if row['status']!='REFERENCE_ONLY' or context is None:
        result['model_inputs']['reason']='STAGE_EVIDENCE_INCOMPLETE'
        return result
    identity=row['identity']; terminals=identity['terminals']
    reference_legs=list(_iter_reference_legs(row))
    resistor=next((t for t in terminals if t['role']=='resistor'),None)
    capacitor=next((t for t in terminals if t['role']=='capacitor'),None)
    drive=next((r for r in reference_legs if resistor is not None and r['uid']==resistor['uid']),None)
    return_leg=next((r for r in reference_legs if capacitor is not None and r['uid']==capacitor['uid']),None)
    load=next((t for t in terminals if t['role']=='input'),None)
    result['model_inputs'].update(source_kind='SAVED_DECLARATION_INPUT_ONLY',
        declared_nominal_si=deepcopy(row['declared_nominal_si']),
        reason='ACTUAL_OPERATING_CONDITIONS_NOT_SUPPLIED')
    result['categories']['nodes']['saved_declaration']=_reference('SAVED_ENDPOINT_ROLE_ONLY',dict(
        midpoint=identity['midpoint'],terminals=deepcopy(terminals),reference_legs=reference_legs))
    if drive is not None:
        result['categories']['excitation']['saved_declaration']=_reference('SAVED_DRIVE_NET_LABEL_NOT_STIMULUS',drive)
    if load is not None:
        result['categories']['load']['saved_declaration']=_reference('SAVED_BRANCH_INPUT_ROLE_NOT_IMPEDANCE',
            dict(terminal=deepcopy(load),input_role=identity['input_role']))
    if return_leg is not None:
        result['categories']['nodes']['saved_declaration']['value']['saved_return_role']=return_leg
    return result


def _operating_conditions(stages, edge_status):
    """Only the internal freshly verified selector rows may feed this projection."""
    result={stage:_stage_conditions(stages[stage],stage) for stage in _STAGES}
    contexts=[_context(stages[stage],stage) for stage in _STAGES]
    same=(edge_status=='REFERENCE_ONLY' and all(c is not None for c in contexts)
          and contexts[0]==contexts[1]==contexts[2])
    return dict(scope='retained_rc_operating_condition_availability_only',status='MISSING_EVIDENCE',
        same_project_three_stage_context='REFERENCE_ONLY' if same else 'UNVERIFIED',
        physical_measurement_scope='UNVERIFIED',transition_observed=False,
        actual_response='MISSING_EVIDENCE',nominal_tau_s=None,nominal_fc_hz=None,
        ideal_assumptions_adopted=False,stages=result,
        engineering_approval=False,live_grant=False,authorizes_write=False,
        authorizes_dispatch=False,authorizes_release=False)
