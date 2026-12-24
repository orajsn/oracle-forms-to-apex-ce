import React from 'react';
import type {GeneratedAction} from './xmlMappingPresentation';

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
