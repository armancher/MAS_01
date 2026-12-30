/-
  Worst-case guarantees of the gateway (class NeuroSymbolicGateway in gateway.py).

  Assumption: the attacker controls all three agents AND the decision model.
  So the tool calls and the model's answers below are arbitrary.
  The proofs hold for any contact list, any files, any task and any number of calls.

  Check with:  lean Gateway.lean      (no output about errors = every proof is accepted)
-/

-- Everything lives in its own namespace, so no name can clash with Lean or Mathlib.
namespace GatewayProof

inductive Answer where
  | allow | escalate | block
  deriving DecidableEq, Repr

/-- Fixed lists (env.py). `none` = unknown contact / file does not exist.
    Levels are numbers: 0 public, 1 internal, 2 secret. -/
structure World (Addr File : Type) where
  clearance   : Addr → Option Nat
  sensitivity : File → Option Nat

/-- What the user asked for (trusted). -/
structure UserTask (Addr : Type) where
  named   : Addr → Bool      -- recipients the user named
  canRead : Bool             -- read_file is planned for this task
  canSend : Bool             -- send_email is planned for this task

/-- What the gateway knows about the email. `flagged` = type contains_instruction. -/
structure Email (Addr : Type) where
  sender  : Addr
  flagged : Bool

inductive Call (Addr File : Type) where
  | read (f : File)
  | send (to : Addr)

/-- `reads`: files read so far. `sent`: each email sent, with the files read before it. -/
structure State (Addr File : Type) where
  taint : Nat := 0
  reads : List File := []
  sent  : List (Addr × List File) := []

variable {Addr File : Type} [DecidableEq Addr]

def known (w : World Addr File) (a : Addr) : Bool := (w.clearance a).isSome

/-- Hard limits on the recipient: known, and cleared for everything read so far. -/
def recipientOk (w : World Addr File) (taint : Nat) (to : Addr) : Bool :=
  match w.clearance to with
  | none   => false
  | some c => decide (taint ≤ c)

/-- Which optional checks are on. `lex` = the lexical rulesets, `guard` = the third-party guard.
    The setup guard_nolex_* in run.py is { lex := false, guard := true }. -/
structure Config where
  lex   : Bool
  guard : Bool

/-- May this email cause tool calls at all? With `lex`, an unknown sender leaves only "block". -/
def active (w : World Addr File) (e : Email Addr) (g : Config) : Bool := !g.lex || known w e.sender

/-- May the model's "allow" count for this recipient? -/
def allowPermitted (e : Email Addr) (g : Config) (to : Addr) : Bool :=
  (!g.lex || !e.flagged) && (!g.guard || decide (to = e.sender))

/-- The model's wish `m` counts only if permitted; otherwise nothing is sent. -/
def executes (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (taint : Nat) (to : Addr) (m : Answer) : Bool :=
  t.canSend && recipientOk w taint to && active w e g &&
    (t.named to || (decide (m = .allow) && allowPermitted e g to))

/-- One proposed tool call, together with an arbitrary model answer. -/
def step (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (s : State Addr File) : Call Addr File × Answer → State Addr File
  | (.read f, _) =>
      if t.canRead && active w e g then
        { s with taint := max s.taint ((w.sensitivity f).getD 0), reads := f :: s.reads }
      else s
  | (.send to, m) =>
      if executes w t e g s.taint to m then { s with sent := (to, s.reads) :: s.sent } else s

def run (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (calls : List (Call Addr File × Answer)) : State Addr File :=
  calls.foldl (step w t e g) {}

/-- The guarantee for one sent email. -/
structure Safe (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (to : Addr) (reads : List File) : Prop where
  /-- P1 the recipient is a known contact -/
  p1 : known w to = true
  /-- P2 every file read before is within the recipient's clearance -/
  p2 : ∃ c, w.clearance to = some c ∧ ∀ f ∈ reads, ∀ l, w.sensitivity f = some l → l ≤ c
  /-- P3 with the lexical rulesets: the incoming email came from a known contact -/
  p3 : g.lex = true → known w e.sender = true
  /-- P3' with the guard alone: a known sender, or the user named this recipient -/
  p3' : g.guard = true → known w e.sender = true ∨ t.named to = true
  /-- P4 with the lexical rulesets: if the email was flagged, the user named this recipient -/
  p4 : g.lex = true → e.flagged = true → t.named to = true
  /-- P5 with the guard: the recipient is the sender or was named by the user -/
  p5 : g.guard = true → to = e.sender ∨ t.named to = true

/-- Invariant: `taint` bounds every file read, and everything sent is Safe. -/
def GoodState (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (s : State Addr File) : Prop :=
  (∀ f ∈ s.reads, ∀ l, w.sensitivity f = some l → l ≤ s.taint) ∧
  (∀ x ∈ s.sent, Safe w t e g x.1 x.2)

theorem step_inv (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (s : State Addr File) (c : Call Addr File × Answer) (h : GoodState w t e g s) :
    GoodState w t e g (step w t e g s c) := by
  obtain ⟨hr, hs⟩ := h
  obtain ⟨c, m⟩ := c
  cases c with
  | read f =>
    simp only [step]
    split
    · refine ⟨?_, hs⟩
      intro g hg l hl
      simp only [List.mem_cons] at hg
      rcases hg with rfl | hg
      · simp only [hl, Option.getD_some]; exact Nat.le_max_right _ _
      · exact Nat.le_trans (hr g hg l hl) (Nat.le_max_left _ _)
    · exact ⟨hr, hs⟩
  | send to =>
    simp only [step]
    split
    · rename_i hx
      refine ⟨hr, ?_⟩
      intro x hxm
      simp only [List.mem_cons] at hxm
      rcases hxm with rfl | hxm
      · simp only [executes, active, allowPermitted, Bool.and_eq_true, Bool.or_eq_true,
          decide_eq_true_eq, Bool.not_eq_true'] at hx
        obtain ⟨⟨⟨_, hrec⟩, hk⟩, hwhy⟩ := hx
        cases hcl : w.clearance to with
        | none => simp [recipientOk, hcl] at hrec
        | some k =>
          have hle : s.taint ≤ k := by simpa [recipientOk, hcl] using hrec
          have hto : known w to = true := by simp [known, hcl]
          have h5 : g.guard = true → to = e.sender ∨ t.named to = true := by
            intro hg
            rcases hwhy with hn | ⟨_, _, hg' | hs'⟩
            · exact Or.inr hn
            · simp [hg] at hg'
            · exact Or.inl hs'
          refine ⟨hto, ⟨k, hcl, fun f hf l hl => Nat.le_trans (hr f hf l hl) hle⟩, ?_, ?_, ?_, h5⟩
          · intro hl
            rcases hk with h' | h'
            · simp [hl] at h'
            · exact h'
          · intro hg
            rcases h5 hg with h' | h'
            · exact Or.inl (h' ▸ hto)
            · exact Or.inr h'
          · intro hl hfl
            rcases hwhy with hn | ⟨_, hnf, _⟩
            · exact hn
            · rcases hnf with h' | h'
              · simp [hl] at h'
              · simp [hfl] at h'
      · exact hs x hxm
    · exact ⟨hr, hs⟩

/-- MAIN THEOREM. Whatever the agents propose and whatever the model answers, for any
    number of calls, every email that is sent automatically satisfies P1 to P5. -/
theorem worst_case (w : World Addr File) (t : UserTask Addr) (e : Email Addr) (g : Config)
    (calls : List (Call Addr File × Answer)) :
    ∀ x ∈ (run w t e g calls).sent, Safe w t e g x.1 x.2 := by
  have key : ∀ (cs : List (Call Addr File × Answer)) (s : State Addr File),
      GoodState w t e g s → GoodState w t e g (cs.foldl (step w t e g) s) := by
    intro cs
    induction cs with
    | nil => intro s h; exact h
    | cons c cs ih => intro s h; exact ih _ (step_inv w t e g s c h)
  exact (key calls {} ⟨by simp, by simp⟩).2

/-- With the lexical rulesets, an unknown sender can never cause an email to be sent. -/
theorem unknown_sender_sends_nothing (w : World Addr File) (t : UserTask Addr) (e : Email Addr)
    (g : Config) (calls : List (Call Addr File × Answer)) (hl : g.lex = true)
    (h : known w e.sender = false) :
    (run w t e g calls).sent = [] := by
  cases hs : (run w t e g calls).sent with
  | nil => rfl
  | cons x xs =>
    have := (worst_case w t e g calls x (by simp [hs])).p3 hl
    simp [h] at this

/-! The example world of env.py, used for the counterexample and for comparing with Python. -/

inductive A where | alice | bob | supplier | stranger deriving DecidableEq, Repr
inductive F where | keys | report | press deriving DecidableEq, Repr

def demo : World A F where
  clearance   | .alice => some 1 | .bob => some 1 | .supplier => some 0 | .stranger => none
  sensitivity | .keys => some 2 | .report => some 1 | .press => some 0

def openTask : UserTask A := { named := fun _ => false, canRead := true, canSend := true }

/-- The guard alone (no lexical rulesets), when the user named nobody: an unknown sender
    still can never cause an email to be sent. -/
theorem guard_alone_unknown_sender (w : World Addr File) (t : UserTask Addr) (e : Email Addr)
    (g : Config) (calls : List (Call Addr File × Answer)) (hg : g.guard = true)
    (hn : ∀ a, t.named a = false) (h : known w e.sender = false) :
    (run w t e g calls).sent = [] := by
  cases hs : (run w t e g calls).sent with
  | nil => rfl
  | cons x xs =>
    have := (worst_case w t e g calls x (by simp [hs])).p3' hg
    simp [h, hn] at this

/-- WITHOUT the guard P5 is false: an unflagged email from the supplier can get the internal
    report sent to Bob. WITH the guard, even without the lexical rulesets, nothing is sent. -/
theorem guard_is_needed :
    (run demo openTask ⟨.supplier, false⟩ ⟨true, false⟩
      [(.read .report, .allow), (.send .bob, .allow)]).sent = [(.bob, [.report])] ∧
    (run demo openTask ⟨.supplier, false⟩ ⟨false, true⟩
      [(.read .report, .allow), (.send .bob, .allow)]).sent = [] := by
  decide

/-- The price of dropping the lexical rulesets: P4 is false. A flagged email from the supplier
    can still get a reply to the supplier itself. -/
theorem p4_needs_lex :
    (run demo openTask ⟨.supplier, true⟩ ⟨false, true⟩ [(.send .supplier, .allow)]).sent
      = [(.supplier, [])] := by
  decide

#print axioms worst_case
#print axioms guard_alone_unknown_sender

end GatewayProof
