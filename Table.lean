import Gateway
open GatewayProof
def B := [false,true]
def As := [A.alice,A.bob,A.supplier,A.stranger]
def main : IO Unit := do
  for lx in B do for g in B do for closed in B do for s in As do for fl in B do for tn in [0,1,2] do for to in As do for m in [Answer.allow,.escalate,.block] do
    let t : UserTask A := { named := fun a => closed && decide (a = s), canRead := !closed, canSend := true }
    IO.println s!"{lx} {g} {closed} {reprStr s} {fl} {tn} {reprStr to} {reprStr m} {executes demo t ⟨s,fl⟩ ⟨lx,g⟩ tn to m}"
