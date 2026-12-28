// Form controls bound to a setting by its path. `test/panel.test.ts` checks
// that every setting of the configuration has one.
import type { ComponentChildren } from 'preact';
import { useEffect, useId, useRef, useState } from 'preact/hooks';
import { bytes, parseBytes } from './format.ts';
import { getPath, same, useStore } from './store.ts';

interface Common {
  path: string;
  label: string;
  help?: ComponentChildren;
}

/** For `aria-describedby`: the ids of the parts that are there. */
export const describedBy = (...ids: (string | false | undefined)[]) =>
  ids.filter(Boolean).join(' ') || undefined;

/** The ids of the error and the help that {@link Field} shows below a control. */
const shownBelow = (id: string, issue: string | undefined, help: ComponentChildren) =>
  describedBy(issue !== undefined && `${id}-issue`, !!help && `${id}-help`);

function Field(props: Common & { id: string; wide?: boolean; children: ComponentChildren }) {
  const store = useStore();
  const issue = store.issue(props.path);
  // Entries of a list have no default.
  const initial =
    props.path.includes('.') && !/\.\d+\./.test(props.path) ? getPath(store.defaults, props.path) : undefined;
  const changed = initial !== undefined && !same(store.value(props.path), initial);
  return (
    <div class={`field${props.wide ? ' wide' : ''}${issue ? ' invalid' : ''}`}>
      <div class="field-label">
        <label for={props.id}>{props.label}</label>
        {changed && (
          <button type="button" class="link" onClick={() => store.set(props.path, initial)}>
            Use default
          </button>
        )}
      </div>
      {props.children}
      {issue && (
        <p class="issue" id={`${props.id}-issue`}>
          {issue}
        </p>
      )}
      {props.help && (
        <p class="help" id={`${props.id}-help`}>
          {props.help}
        </p>
      )}
    </div>
  );
}

export function Text(props: Common & { placeholder?: string; wide?: boolean }) {
  const store = useStore();
  const id = useId();
  return (
    <Field {...props} id={id}>
      <input
        id={id}
        value={store.value<string | null>(props.path) ?? ''}
        aria-describedby={shownBelow(id, store.issue(props.path), props.help)}
        placeholder={props.placeholder}
        spellcheck={false}
        autocomplete="off"
        onInput={(e) => store.set(props.path, e.currentTarget.value)}
      />
    </Field>
  );
}

/**
 * The text of an input whose text is not always a value. While it cannot be
 * read, the draft gets back what it had when editing began: a half erased
 * number must not stay there, not even after a change of the page.
 */
function useTypedText<T extends string | number>(
  value: T,
  read: (text: string) => T | null,
  change: (value: T) => void,
) {
  const { resets } = useStore();
  const [text, setText] = useState(String(value));
  /** What the draft holds through this input. */
  const own = useRef(value);
  /** The last value before the editing that goes on now. */
  const before = useRef(value);
  // Another value, or a draft that was thrown away, replaces what was typed.
  const follow = () => {
    own.current = before.current = value;
    setText(String(value));
  };
  useEffect(() => {
    if (value !== own.current) follow();
  }, [value]);
  useEffect(follow, [resets]);
  return {
    value: text,
    'aria-invalid': read(text) === null,
    onFocus: () => {
      before.current = value;
    },
    onInput: (e: { currentTarget: HTMLInputElement }) => {
      const typed = e.currentTarget.value;
      setText(typed);
      own.current = read(typed) ?? before.current;
      if (own.current !== value) change(own.current);
    },
  };
}

/**
 * A whole number. The input keeps its own text, so that it can be emptied and
 * typed again; only a number reaches `onValue`.
 */
export function NumberInput(props: {
  id: string;
  value: number;
  min: number;
  max?: number | undefined;
  /** The smallest number that `onValue` gets. */
  least?: number;
  describedBy?: string | undefined;
  onValue: (value: number) => void;
}) {
  const read = (text: string) => {
    const number = Number(text);
    return text !== '' && Number.isSafeInteger(number) && number >= (props.least ?? 0) ? number : null;
  };
  const typed = useTypedText(props.value, read, props.onValue);
  const invalid = typed['aria-invalid'];
  return (
    <>
      <input
        {...typed}
        id={props.id}
        type="number"
        min={props.min}
        max={props.max}
        aria-describedby={describedBy(invalid && `${props.id}-number`, props.describedBy)}
      />
      {invalid && (
        <p class="issue" id={`${props.id}-number`}>
          Write a whole number.
        </p>
      )}
    </>
  );
}

export function Num(props: Common & { min?: number; max?: number; unit?: string }) {
  const store = useStore();
  const id = useId();
  return (
    <Field {...props} id={id}>
      <div class="with-unit">
        <NumberInput
          id={id}
          value={store.value<number>(props.path)}
          min={props.min ?? 0}
          max={props.max}
          describedBy={shownBelow(id, store.issue(props.path), props.help)}
          onValue={(value) => store.set(props.path, value)}
        />
        {props.unit && <span>{props.unit}</span>}
      </div>
    </Field>
  );
}

/** A byte count. Text that is not a size never reaches the draft. */
export function Size(props: Common & { used?: number; minimum: string }) {
  const store = useStore();
  const id = useId();
  const value = store.value<string>(props.path);
  const typed = useTypedText(
    value,
    (text) => (parseBytes(text) === null ? null : text.trim()),
    (size) => store.set(props.path, size),
  );
  const invalid = typed['aria-invalid'];
  const limit = parseBytes(value) ?? 0;
  return (
    <Field {...props} id={id}>
      <input
        {...typed}
        id={id}
        aria-describedby={describedBy(
          invalid && `${id}-size`,
          `${id}-limits`,
          shownBelow(id, store.issue(props.path), props.help),
        )}
        spellcheck={false}
      />
      {invalid && (
        <p class="issue" id={`${id}-size`}>
          Write a size such as 8MiB.
        </p>
      )}
      <p class="help" id={`${id}-limits`}>
        {props.used !== undefined && limit > 0 && `${bytes(props.used)} in use now. `}
        Minimum {props.minimum}.
      </p>
    </Field>
  );
}

export function Toggle(props: Common & { disabled?: boolean }) {
  const store = useStore();
  const id = useId();
  const issue = store.issue(props.path);
  return (
    <div class="field toggle">
      <input
        id={id}
        type="checkbox"
        role="switch"
        aria-checked={store.value<boolean>(props.path)}
        checked={store.value<boolean>(props.path)}
        disabled={props.disabled}
        aria-describedby={shownBelow(id, issue, props.help)}
        onChange={(e) => store.set(props.path, e.currentTarget.checked)}
      />
      <div>
        <label for={id}>{props.label}</label>
        {props.help && (
          <p class="help" id={`${id}-help`}>
            {props.help}
          </p>
        )}
        {issue && (
          <p class="issue" id={`${id}-issue`}>
            {issue}
          </p>
        )}
      </div>
    </div>
  );
}

export function Select(props: Common & { options: [value: string, label: string][]; empty?: string }) {
  const store = useStore();
  const id = useId();
  return (
    <Field {...props} id={id}>
      <select
        id={id}
        value={store.value<string | null>(props.path) ?? ''}
        aria-describedby={shownBelow(id, store.issue(props.path), props.help)}
        onChange={(e) => store.set(props.path, e.currentTarget.value === '' ? null : e.currentTarget.value)}
      >
        {props.empty && <option value="">{props.empty}</option>}
        {props.options.map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
    </Field>
  );
}

/** One entry per line. Blank lines are kept while typing and dropped on blur. */
export function Lines(props: Common & { placeholder?: string; rows?: number }) {
  const store = useStore();
  const id = useId();
  const saved = store.value<string[]>(props.path).join('\n');
  const [text, setText] = useState(saved);
  const parse = (value: string) =>
    value
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
  useEffect(() => {
    setText((current) => (parse(current).join('\n') === saved ? current : saved));
  }, [saved]);
  // Errors of single lines have their own path below this one.
  const inside = store.issue(props.path) === undefined ? store.issueBelow(props.path) : undefined;
  return (
    <Field {...props} id={id} wide>
      <textarea
        id={id}
        rows={props.rows ?? Math.min(12, Math.max(2, text.split('\n').length))}
        placeholder={props.placeholder}
        spellcheck={false}
        value={text}
        aria-describedby={describedBy(
          inside !== undefined && `${id}-line`,
          shownBelow(id, store.issue(props.path), props.help),
        )}
        onInput={(e) => {
          setText(e.currentTarget.value);
          store.set(props.path, parse(e.currentTarget.value));
        }}
        onBlur={() => setText(saved)}
      />
      {inside && (
        <p class="issue" id={`${id}-line`}>
          {inside}
        </p>
      )}
    </Field>
  );
}
