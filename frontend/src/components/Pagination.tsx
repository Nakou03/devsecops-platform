export function Pagination({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}) {
  if (total <= limit) return null;
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.ceil(total / limit);
  return (
    <nav className="pagination" aria-label="Pagination">
      <button type="button" className="button" disabled={page <= 1} onClick={() => onChange(offset - limit)}>
        Précédent
      </button>
      <span>
        Page {page} / {pages}
      </span>
      <button type="button" className="button" disabled={page >= pages} onClick={() => onChange(offset + limit)}>
        Suivant
      </button>
    </nav>
  );
}
