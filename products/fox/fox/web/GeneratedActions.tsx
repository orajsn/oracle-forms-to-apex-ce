import React from 'react';
import type {GeneratedAction,SavedTextEdit} from './xmlMappingPresentation';

export function SavedTextInstructions({edits}:{edits:SavedTextEdit[]}) {
 return <details style={{overflowWrap:'anywhere'}}>
  <summary>How to try saved text in APEX ({edits.length})</summary>
  <p>Synthetic test data only. This has not been runtime verified or accepted by the business; it does not establish trigger parity.</p>
  {edits.map((edit,i)=><section key={i}>
   <h4>{edit.form} · {edit.screen}.{edit.field}</h4>
   <p>Open {edit.parent} on page {edit.page}. On a row, select <strong>{edit.selector===null?'View related records':'Choose related records'}</strong>{edit.selector!==null&&<> and choose {edit.screen} on page {edit.selector}</>}. On details page {edit.details}, select <strong>Edit text</strong>. On page {edit.editor}, enter one nonblank line of up to {edit.max_bytes} bytes and select <strong>Save text</strong>. Reopen the row to check the saved text.</p>
   {edit.examples&&<p>Try example keys A and B.</p>}
  </section>)}
 </details>;
}

export default function GeneratedActions({actions}:{actions:GeneratedAction[]}) {
 return <details style={{overflowWrap:'anywhere'}}>
  <summary>What to try in APEX ({actions.length})</summary>
  <p>These actions were generated for saved synthetic data. They have not been runtime verified or accepted by the business. Test each result in APEX and ask the business owner to review it.</p>
  {actions.map((action,i)=><section key={i}>
   <h4>{action.form} · {action.screen}</h4>
   {action.kind==='parent_detail_total'?<p>On parent report page {action.page}, check that {action.field} totals {action.related_field} from {action.related_screen}. With no matching details, the total should be zero.</p>:<p>On report page {action.page}, select <strong>Choose parent</strong>. Find a row in {action.related_screen} and select <strong>Show matching details</strong>. On page {action.destination}, check that every {action.screen}.{action.field} matches the selected {action.related_screen}.{action.related_field}. The original report remains unfiltered.</p>}
   {action.example_keys&&<p>After running sample-data.sql, try {action.example_keys[0]}, {action.example_keys[1]} and {action.example_keys[2]}. {action.kind==='parent_detail_total'?'Expect totals of 10, 25 and 0.':'Expect 2, 1 and 0 matching rows.'}</p>}
   {action.edit&&<p>Open related records on page {action.edit.details}. Choose <strong>Edit amount</strong> on one row. On page {action.edit.editor}, change {action.related_field} and select <strong>Save amount</strong>. Open the row again to check the saved value, then refresh page {action.page} to check the total. This changes test data only.</p>}
  </section>)}
 </details>;
}
