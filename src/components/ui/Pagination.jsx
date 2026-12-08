import React from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';

export function Pagination({ currentPage, totalPages, totalItems, onPageChange }) {
  if (totalPages <= 1) return null;

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-t border-[#B7D0EC] bg-[#DCEAF9]/45 text-xs text-[#64748B]">
      <span>
        Page <strong className="text-[#17365D]">{currentPage}</strong> of{' '}
        <strong className="text-[#17365D]">{totalPages}</strong> ({totalItems} records)
      </span>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          disabled={currentPage <= 1}
          onClick={() => onPageChange(currentPage - 1)}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[#3478D5] bg-white text-[#17365D] hover:bg-[#DCEAF9] disabled:opacity-40 cursor-pointer"
        >
          <ChevronLeft className="w-3.5 h-3.5" /> Prev
        </button>
        <button
          type="button"
          disabled={currentPage >= totalPages}
          onClick={() => onPageChange(currentPage + 1)}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[#3478D5] bg-white text-[#17365D] hover:bg-[#DCEAF9] disabled:opacity-40 cursor-pointer"
        >
          Next <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
